"""Quét từ khoá cấu trúc PDF nguy hiểm (kiểu ``pdfid``) và entropy của các stream.

Hai lượt đếm được đối chiếu với nhau:

* ``raw_count``    - đếm trên byte thô của file (đã bỏ phần thân stream), có giải mã tên
                     dạng ``/J#61vaScript`` để lộ kỹ thuật làm rối tên.
* ``parsed_count`` - đếm trên các object do PyMuPDF phân tích, gồm cả object bị giấu
                     trong ``/ObjStm`` (nén) mà lượt raw không thấy.

Chênh lệch giữa hai con số là dấu hiệu giấu keyword.
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from typing import Dict, List, Optional

from ._compat import fitz
from .utils import shannon_entropy, find_pdf_header

logger = logging.getLogger(__name__)

ENTROPY_THRESHOLD = 7.2        # bit/byte: ngưỡng nghi ngờ payload mã hoá/nén bất thường
ENTROPY_MIN_LENGTH = 256       # bỏ qua stream quá nhỏ (entropy không có ý nghĩa)
MAX_STREAMS = 5000
MAX_ENTROPY_SAMPLE = 2 * 1024 * 1024
TOP_STREAMS_REPORTED = 40
TRAILING_DATA_THRESHOLD = 1024

# name -> (mức độ, mô tả tiếng Việt)
KEYWORDS: Dict[str, dict] = {
    "/OpenAction": {"severity": "medium", "description": "Tự động thực thi hành động ngay khi mở tài liệu."},
    "/AA": {"severity": "medium", "description": "Additional Actions: kích hoạt hành động theo sự kiện (mở/đóng trang, di chuột...)."},
    "/Launch": {"severity": "high", "description": "Chạy chương trình hoặc lệnh hệ thống bên ngoài PDF."},
    "/JavaScript": {"severity": "medium", "description": "Action JavaScript: nhúng mã script thực thi trong trình đọc PDF."},
    "/JS": {"severity": "medium", "description": "Khoá chứa mã JavaScript của action/field."},
    "/RichMedia": {"severity": "high", "description": "Nhúng Flash/media: bề mặt khai thác lịch sử rất lớn."},
    "/ObjStm": {"severity": "low", "description": "Object stream: nén/ẩn nhiều object (phổ biến ở PDF hiện đại nhưng cũng dùng để giấu keyword)."},
    "/AcroForm": {"severity": "low", "description": "Biểu mẫu tương tác (có thể chứa script hoặc dùng cho phishing)."},
    "/XFA": {"severity": "medium", "description": "XML Forms Architecture: có thể chứa script và là vector khai thác lịch sử."},
    "/JBIG2Decode": {"severity": "medium", "description": "Bộ giải mã ảnh JBIG2 (liên quan các lỗ hổng như CVE-2009-0658)."},
    "/EmbeddedFile": {"severity": "medium", "description": "Có tệp đính kèm nhúng trong PDF."},
    "/SubmitForm": {"severity": "medium", "description": "Gửi dữ liệu biểu mẫu ra máy chủ bên ngoài (phishing/exfiltration)."},
    "/GoToR": {"severity": "medium", "description": "Nhảy tới tài liệu từ xa (có thể rò rỉ thông tin xác thực NTLM)."},
    "/GoToE": {"severity": "medium", "description": "Nhảy tới tài liệu nhúng."},
    "/ImportData": {"severity": "medium", "description": "Nhập dữ liệu từ file ngoài vào biểu mẫu."},
    "/URI": {"severity": "info", "description": "Liên kết URI (xem tab Links)."},
    "/Encrypt": {"severity": "info", "description": "Tài liệu có mã hoá."},
}
INFO_COUNTS = ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref")

_STREAM_BODY = re.compile(rb"(?<![a-zA-Z])stream\r?\n.*?endstream", re.DOTALL)
_NAME_TOKEN = re.compile(rb"/([^\s/\\\[\]<>()%{}\x00]+)")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_COLORS = re.compile(rb"/Colors\s+(\d+)")
_NAME_TOKEN_STR = re.compile(r"/([^\s/\\\[\]<>()%{}\x00]+)")

_SKIP_ENTROPY_SUBTYPES = ("/Image",)
_SKIP_ENTROPY_KEYS = ("FontFile", "FontFile2", "FontFile3")


def _decode_name(raw_name: bytes) -> bytes:
    return _HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), raw_name)


# ---------------------------------------------------------------- lượt 1: byte thô
def scan_keywords_bytes(raw: bytes) -> dict:
    """Đếm keyword trên byte thô. Dùng được cả khi PDF hỏng không mở được bằng PyMuPDF."""
    body_stripped = _STREAM_BODY.sub(b"stream endstream", raw)
    raw_counts: Counter = Counter()
    obfuscated: Counter = Counter()
    known = {k.lstrip("/").encode(): k for k in KEYWORDS}
    for m in _NAME_TOKEN.finditer(body_stripped):
        written = m.group(1)
        decoded = _decode_name(written)
        if decoded in known:
            name = known[decoded]
            raw_counts[name] += 1
            if written != decoded:
                obfuscated[(("/" + written.decode("latin-1")), name)] += 1
    basic = {}
    for word in INFO_COUNTS:
        pattern = (rb"(?<![a-zA-Z])" + word.encode() + rb"(?![a-zA-Z])")
        basic[word] = len(re.findall(pattern, body_stripped))
    basic["%%EOF"] = raw.count(b"%%EOF")
    colors_over = [int(v) for v in _COLORS.findall(body_stripped) if int(v) > 2 ** 24]
    return {
        "raw_counts": dict(raw_counts),
        "obfuscated": [{"written": w, "decoded": d, "count": c} for (w, d), c in obfuscated.items()],
        "basic_counts": basic,
        "colors_over_2_24": len(colors_over),
        "_body": body_stripped,
    }


def _structure_anomalies(raw: bytes, basic: dict) -> List[dict]:
    out: List[dict] = []

    def add(id_, sev, title, detail):
        out.append({"id": id_, "severity": sev, "title": title, "detail": detail})

    if basic.get("obj", 0) != basic.get("endobj", 0):
        add("STRUCT_OBJ_MISMATCH", "medium", "Số 'obj' và 'endobj' không khớp",
            f"obj={basic.get('obj')} endobj={basic.get('endobj')}: file bị cắt, chỉnh sửa hoặc cố ý làm hỏng parser.")
    if basic.get("stream", 0) != basic.get("endstream", 0):
        add("STRUCT_STREAM_MISMATCH", "medium", "Số 'stream' và 'endstream' không khớp",
            f"stream={basic.get('stream')} endstream={basic.get('endstream')}.")
    if basic.get("startxref", 0) == 0 and basic.get("xref", 0) == 0:
        add("STRUCT_NO_XREF", "low", "Không có bảng xref/startxref",
            "Cấu trúc tham chiếu bị thiếu; trình đọc phải dựng lại (rebuild).")
    last_eof = raw.rfind(b"%%EOF")
    if last_eof >= 0:
        trailing = len(raw) - (last_eof + 5)
        tail = raw[last_eof + 5:].strip(b"\r\n \t\x00")
        if len(tail) > TRAILING_DATA_THRESHOLD:
            add("STRUCT_TRAILING_DATA", "medium", "Dữ liệu thừa sau %%EOF cuối cùng",
                f"{trailing} byte sau %%EOF: có thể là payload gắn kèm.")
    offset = find_pdf_header(raw[:1032])
    if offset > 0:
        add("STRUCT_HEADER_OFFSET", "medium", "Header %PDF- lệch khỏi byte 0",
            f"Header ở offset {offset}.")
    return out


# ---------------------------------------------------------------- lượt 2: object đã parse
def _parsed_counts(doc) -> Counter:
    counts: Counter = Counter()
    known = set(KEYWORDS)
    for xref in range(1, doc.xref_length()):
        try:
            text = doc.xref_object(xref)
        except Exception:  # noqa: BLE001
            continue
        for m in _NAME_TOKEN_STR.finditer(text):
            name = "/" + m.group(1)
            if name in known:
                counts[name] += 1
    return counts


# ---------------------------------------------------------------- stream & entropy
def _filters_of(doc, xref: int) -> List[str]:
    try:
        kind, value = doc.xref_get_key(xref, "Filter")
    except Exception:  # noqa: BLE001
        return []
    if kind == "null" or not value:
        return []
    return [f.lstrip("/") for f in re.findall(r"/[A-Za-z0-9]+", value)]


def analyze_streams(doc) -> dict:
    streams: List[dict] = []
    filter_counter: Counter = Counter()
    multi_filter: List[dict] = []
    total = 0
    analyzed = 0
    for xref in range(1, doc.xref_length()):
        try:
            if not doc.xref_is_stream(xref):
                continue
        except Exception:  # noqa: BLE001
            continue
        total += 1
        if analyzed >= MAX_STREAMS:
            continue
        try:
            obj_text = doc.xref_object(xref)
            filters = _filters_of(doc, xref)
            for f in filters:
                filter_counter[f] += 1
            kind = "content/other"
            if "/Subtype /Image" in obj_text or "/Subtype/Image" in obj_text:
                kind = "image"
            elif any(f"/{k}" in obj_text for k in _SKIP_ENTROPY_KEYS) or "/Length1" in obj_text:
                kind = "font"
            elif "/Type /EmbeddedFile" in obj_text or "/Type/EmbeddedFile" in obj_text:
                kind = "embedded_file"
            elif "/Type /ObjStm" in obj_text or "/Type/ObjStm" in obj_text:
                kind = "objstm"
            elif "/Type /XRef" in obj_text or "/Type/XRef" in obj_text:
                kind = "xref"
            elif "/N " in obj_text and "/Alternate" in obj_text:
                kind = "icc"
            raw_data = doc.xref_stream_raw(xref) or b""
            decoded = doc.xref_stream(xref) or b""
        except Exception as e:  # noqa: BLE001
            logger.debug("Lỗi đọc stream %s: %s", xref, e)
            continue
        analyzed += 1
        e_raw = shannon_entropy(raw_data[:MAX_ENTROPY_SAMPLE])
        e_dec = shannon_entropy(decoded[:MAX_ENTROPY_SAMPLE])
        reasons: List[str] = []
        if kind == "content/other" and len(decoded) >= ENTROPY_MIN_LENGTH:
            if not filters and e_dec >= 7.0:
                reasons.append("Stream không khai báo filter nhưng entropy rất cao: nghi payload đã mã hoá/nén ngoài chuẩn PDF.")
            elif e_dec >= ENTROPY_THRESHOLD:
                reasons.append(f"Entropy sau giải nén {e_dec:.2f} ≥ {ENTROPY_THRESHOLD}: nghi payload mã hoá hoặc bị nén nhiều lớp.")
        if len(filters) >= 3 or len(filters) != len(set(filters)):
            reasons.append("Chuỗi filter lồng nhiều lớp/lặp lại: kỹ thuật làm rối thường gặp.")
            multi_filter.append({"xref": xref, "filters": filters})
        if any(f in ("ASCIIHexDecode", "ASCII85Decode", "RunLengthDecode") for f in filters) and kind == "content/other":
            reasons.append("Dùng filter mã hoá văn bản (ASCIIHex/ASCII85/RunLength): thường dùng để né chữ ký.")
        streams.append({
            "xref": xref, "type": kind, "filters": filters,
            "raw_length": len(raw_data), "decoded_length": len(decoded),
            "entropy_raw": round(e_raw, 3), "entropy_decoded": round(e_dec, 3),
            "suspicious": bool(reasons), "reasons": reasons,
        })
    streams.sort(key=lambda s: (not s["suspicious"], -s["entropy_decoded"]))
    flagged = [s for s in streams if s["suspicious"]]
    high_entropy = [s for s in flagged if any("Entropy" in r or "entropy" in r for r in s["reasons"])]
    return {
        "total": total, "analyzed": analyzed, "threshold": ENTROPY_THRESHOLD,
        "suspicious_count": len(flagged), "high_entropy_count": len(high_entropy),
        "multi_filter_count": len(multi_filter),
        "filters": dict(filter_counter),
        "max_entropy": max((s["entropy_decoded"] for s in streams if s["type"] == "content/other"), default=0.0),
        "top": streams[:TOP_STREAMS_REPORTED],
    }


# ---------------------------------------------------------------- corpus cho YARA
def build_corpus(doc, cap: int = 24 * 1024 * 1024) -> bytes:
    """Gộp object (đã giải nén ObjStm) và stream văn bản để quét YARA, kể cả nội dung bị nén."""
    parts: List[bytes] = []
    size = 0
    for xref in range(1, doc.xref_length()):
        if size >= cap:
            break
        try:
            chunk = f"\n%% obj {xref}\n{doc.xref_object(xref)}\n".encode("utf-8", "replace")
            if doc.xref_is_stream(xref):
                text = doc.xref_object(xref)
                if "/Subtype /Image" not in text and "/Length1" not in text and "/FontFile" not in text:
                    chunk += (doc.xref_stream(xref) or b"")[: 4 * 1024 * 1024]
        except Exception:  # noqa: BLE001
            continue
        parts.append(chunk)
        size += len(chunk)
    return b"".join(parts)


# ---------------------------------------------------------------- hàm chính
def scan_structure(raw: Optional[bytes], doc=None) -> dict:
    """Quét cấu trúc. ``raw`` là toàn bộ byte file; ``doc`` là fitz.Document (có thể None)."""
    notes: List[str] = []
    raw = raw or b""
    scan = scan_keywords_bytes(raw)
    parsed: Counter = Counter()
    streams = {"total": 0, "analyzed": 0, "threshold": ENTROPY_THRESHOLD, "suspicious_count": 0,
               "high_entropy_count": 0, "multi_filter_count": 0, "filters": {}, "max_entropy": 0.0, "top": []}
    pages = 0
    if doc is not None:
        try:
            parsed = _parsed_counts(doc)
            streams = analyze_streams(doc)
            pages = len(doc)
        except Exception as e:  # noqa: BLE001
            notes.append(f"Lỗi khi quét object đã phân tích: {e}")
    else:
        notes.append("Không mở được PDF bằng PyMuPDF: chỉ có kết quả đếm trên byte thô.")

    keywords = []
    for name, meta in KEYWORDS.items():
        raw_c = scan["raw_counts"].get(name, 0)
        parsed_c = parsed.get(name, 0)
        if name == "/EmbeddedFile":
            extra = len(re.findall(rb"/EmbeddedFiles\b", scan["_body"]))
            raw_c += extra
        obf = sum(o["count"] for o in scan["obfuscated"] if o["decoded"] == name)
        keywords.append({
            "name": name, "severity": meta["severity"], "description": meta["description"],
            "raw_count": raw_c, "parsed_count": parsed_c, "count": max(raw_c, parsed_c),
            "hidden_in_objstm": max(0, parsed_c - raw_c) if raw_c < parsed_c else 0,
            "obfuscated_count": obf,
        })
    keywords.sort(key=lambda k: (-{"high": 3, "medium": 2, "low": 1, "info": 0}[k["severity"]], -k["count"], k["name"]))
    basic = dict(scan["basic_counts"])
    basic["pages"] = pages
    return {
        "keywords": keywords,
        "dangerous_present": [k["name"] for k in keywords if k["count"] and k["severity"] in ("high", "medium")],
        "basic_counts": basic,
        "obfuscated_names": scan["obfuscated"],
        "colors_over_2_24": scan["colors_over_2_24"],
        "anomalies": _structure_anomalies(raw, scan["basic_counts"]) if raw else [],
        "streams": streams,
        "notes": notes,
    }


def keyword_count(structure: dict, name: str) -> int:
    for k in structure.get("keywords", []):
        if k["name"] == name:
            return k["count"]
    return 0
