"""Phân tích tệp đính kèm & stream ẩn trong PDF.

Nguồn phát hiện
---------------
1. ``/EmbeddedFiles`` (name tree) qua API ``embfile_*`` của PyMuPDF.
2. Chú thích ``FileAttachment`` trên trang.
3. Stream ``/Type /EmbeddedFile`` "mồ côi" không nằm trong name tree (cố tình giấu).

Với mỗi file: SHA-256 (+MD5/SHA-1), loại thật theo magic bytes, so khớp với đuôi khai báo, cờ
thực thi/script/macro, đối chiếu VirusTotal (qua client có cache) và quét YARA. File nhúng có thể
được trích ra thư mục cách ly (``extract_dir``) dưới dạng ``<sha256>.quarantine`` - không bao giờ
được ghi đè lên hay thực thi.
"""
from __future__ import annotations

import io
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import List, Optional

from ._compat import fitz
from .hash_checker import calculate_bytes_hashes
from .structure_scanner import scan_keywords_bytes
from .utils import human_size, safe_filename, sniff_file_type

logger = logging.getLogger(__name__)

MAX_EMBEDDED_FILES = 200
MAX_EMBEDDED_BYTES = 100 * 1024 * 1024

EXECUTABLE_EXT = {".exe", ".dll", ".scr", ".com", ".msi", ".sys", ".cpl", ".pif", ".jar", ".lnk",
                  ".apk", ".elf", ".bin", ".so", ".dmg", ".app"}
SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
              ".hta", ".sh", ".py", ".pl", ".reg", ".vba"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ppam", ".xlsb", ".doc", ".xls", ".ppt", ".rtf"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar"}
DOUBLE_EXT = re.compile(r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf)\s*\.(exe|scr|bat|cmd|com|js|jse|vbs|vbe|ps1|hta|lnk|pif)$")

_EXT_BY_KIND = {  # đuôi hợp lệ cho từng loại nội dung thật
    "pe": {".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".com"},
    "elf": {".elf", ".so", ".bin", ""},
    "pdf": {".pdf"},
    "png": {".png"}, "jpeg": {".jpg", ".jpeg"}, "gif": {".gif"},
    "zip": {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".odt", ".apk"},
    "ole": {".doc", ".xls", ".ppt", ".msi", ".dot", ".xlt"},
    "rtf": {".rtf", ".doc"},
}


def _ext(name: str) -> str:
    return os.path.splitext(name or "")[1].lower()


def _inspect_zip(data: bytes) -> dict:
    """Nhìn vào ZIP để phân biệt OOXML có macro, JAR, ..."""
    info = {"macro": False, "jar": False, "ooxml": False}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = [n.lower() for n in z.namelist()[:2000]]
        info["macro"] = any(n.endswith("vbaproject.bin") for n in names)
        info["jar"] = any(n == "meta-inf/manifest.mf" for n in names)
        info["ooxml"] = "[content_types].xml" in names
    except (zipfile.BadZipFile, OSError, RuntimeError):
        pass
    return info


def _assess(name: str, data: bytes) -> dict:
    """Đánh giá rủi ro một file nhúng dựa trên đuôi khai báo và nội dung thật."""
    ext = _ext(name)
    sniff = sniff_file_type(data[:4096])
    kind = sniff["kind"]
    reasons: List[str] = []
    risk = "info"
    dangerous = False
    is_exec = False
    is_script = False

    def raise_to(level: str) -> None:
        nonlocal risk
        order = {"info": 0, "low": 1, "medium": 2, "high": 3}
        if order[level] > order[risk]:
            risk = level

    if ext in EXECUTABLE_EXT:
        reasons.append(f"Đuôi file thực thi ({ext}).")
        is_exec = True
        raise_to("high")
    if ext in SCRIPT_EXT:
        reasons.append(f"Đuôi file script ({ext}).")
        is_script = True
        raise_to("high")
    if sniff["executable"]:
        reasons.append(f"Nội dung thật là {sniff['label']}.")
        if kind == "script":
            is_script = True
        else:
            is_exec = True
        raise_to("high")
    if DOUBLE_EXT.search(name or ""):
        reasons.append("Đuôi kép đánh lừa (ví dụ report.pdf.exe).")
        raise_to("high")
        dangerous = True
    zip_info = _inspect_zip(data) if kind == "zip" else {}
    if zip_info.get("macro") or (kind == "ole" and ext in (".doc", ".xls", ".ppt", ".dot", ".xlt")):
        reasons.append("Tài liệu Office có thể chứa macro (VBA).")
        raise_to("medium")
    if ext in (".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ppam"):
        reasons.append(f"Đuôi cho phép macro ({ext}).")
        raise_to("high" if zip_info.get("macro") else "medium")
    if zip_info.get("jar"):
        reasons.append("Gói JAR (Java) có thể thực thi mã.")
        is_exec = True
        raise_to("high")
    if kind == "pdf":
        reasons.append("PDF lồng trong PDF (nested) - có thể che giấu payload.")
        raise_to("medium")
    if ext in ARCHIVE_EXT or kind in ("rar", "7z", "cab"):
        reasons.append("File nén/đĩa ảnh có thể chứa file thực thi.")
        raise_to("medium")
    mismatch = False
    expected = _EXT_BY_KIND.get(kind)
    if expected is not None and ext not in expected and kind not in ("text", "unknown"):
        mismatch = True
        reasons.append(f"Đuôi '{ext or '(không có)'}' không khớp nội dung thật ({sniff['label']}).")
        raise_to("high" if sniff["executable"] else "medium")
    if is_exec or is_script:
        dangerous = True
    return {"detected_type": sniff["label"], "detected_kind": kind, "extension": ext,
            "magic_mismatch": mismatch, "is_executable": is_exec, "is_script": is_script,
            "macro_capable": bool(zip_info.get("macro")), "dangerous": dangerous,
            "risk": risk, "reasons": reasons}


def _collect(doc) -> List[dict]:
    """Thu thập (tên, dữ liệu, nguồn, ...) của mọi file nhúng; khử trùng theo SHA-256."""
    found: List[dict] = []
    seen = set()

    def push(name, filename, data, source, desc="", page=None):
        if data is None or len(found) >= MAX_EMBEDDED_FILES:
            return
        h = calculate_bytes_hashes(data[:MAX_EMBEDDED_BYTES])
        key = (h["SHA-256"], name)
        if key in seen:
            return
        seen.add(key)
        found.append({"name": name, "filename": filename or name, "data": data[:MAX_EMBEDDED_BYTES],
                      "hashes": h, "source": source, "description": desc, "page": page,
                      "size": len(data)})

    try:
        for i in range(doc.embfile_count()):
            try:
                info = doc.embfile_info(i)
                name = info.get("name") or f"embedded_{i}"
                push(name, info.get("ufilename") or info.get("filename") or name, doc.embfile_get(i),
                     "EmbeddedFiles (name tree)", info.get("description", ""))
            except Exception as e:  # noqa: BLE001
                logger.debug("Lỗi embfile %s: %s", i, e)
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi liệt kê embfile: %s", e)

    try:
        for page in doc:
            for annot in (page.annots() or []):
                if annot.type[0] == getattr(fitz, "PDF_ANNOT_FILE_ATTACHMENT", 16):
                    try:
                        fi = annot.file_info or {}
                        name = fi.get("filename") or f"attachment_p{page.number + 1}"
                        push(name, name, annot.get_file(), "FileAttachment annotation",
                             fi.get("description", ""), page.number + 1)
                    except Exception as e:  # noqa: BLE001
                        logger.debug("Lỗi file attachment: %s", e)
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi quét annotation: %s", e)

    known_hashes = {f["hashes"]["SHA-256"] for f in found}
    try:
        for xref in range(1, doc.xref_length()):
            if doc.xref_get_key(xref, "Type")[1] == "/EmbeddedFile" and doc.xref_is_stream(xref):
                data = doc.xref_stream(xref)
                if data is None:
                    continue
                h = calculate_bytes_hashes(data[:MAX_EMBEDDED_BYTES])["SHA-256"]
                if h not in known_hashes:
                    known_hashes.add(h)
                    push(f"hidden_stream_{xref}", f"hidden_stream_{xref}", data,
                         "Stream /EmbeddedFile mồ côi (không nằm trong name tree)")
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi quét stream mồ côi: %s", e)
    return found


def extract_embedded_files(doc) -> List[dict]:
    """Trả về danh sách file nhúng kèm dữ liệu thô (dùng nội bộ hoặc cho công cụ khác)."""
    return _collect(doc)


def analyze_embedded(doc, vt_client=None, check_vt: bool = False, yara_scanner=None,
                     extract_dir: Optional[str] = None) -> dict:
    """Phân tích tất cả file nhúng. ``doc`` có thể là None (PDF không mở được)."""
    result = {"count": 0, "files": [], "has_executable": False, "has_script": False,
              "has_dangerous": False, "has_macro_capable": False, "extracted_dir": None, "errors": []}
    if doc is None:
        return result
    try:
        collected = _collect(doc)
    except Exception as e:  # noqa: BLE001
        result["errors"].append(f"Lỗi thu thập file nhúng: {e}")
        return result

    out_dir: Optional[Path] = None
    if extract_dir and collected:
        out_dir = Path(extract_dir)
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            result["extracted_dir"] = str(out_dir.resolve())
        except OSError as e:
            result["errors"].append(f"Không tạo được thư mục cách ly: {e}")
            out_dir = None

    for item in collected:
        data = item.pop("data")
        assessment = _assess(item["filename"], data)
        entry = {**item, **assessment, "size_human": human_size(item["size"]),
                 "sha256": item["hashes"]["SHA-256"], "vt": None, "yara": [],
                 "nested_pdf_keywords": [], "extracted_to": None}
        if assessment["detected_kind"] == "pdf":
            nested = scan_keywords_bytes(data)
            dangerous = [k for k in ("/OpenAction", "/Launch", "/JavaScript", "/JS", "/AA", "/RichMedia")
                         if nested["raw_counts"].get(k)]
            entry["nested_pdf_keywords"] = dangerous
            if dangerous:
                entry["reasons"].append("PDF lồng nhau chứa keyword nguy hiểm: " + ", ".join(dangerous) + ".")
                entry["risk"] = "high"
                entry["dangerous"] = True
        if yara_scanner is not None and getattr(yara_scanner, "available", False):
            try:
                entry["yara"] = yara_scanner.scan_bytes(data, label=f"embedded:{item['filename']}")
                if any(m.get("severity") == "high" for m in entry["yara"]):
                    entry["risk"] = "high"
                    entry["dangerous"] = True
                    entry["reasons"].append("Khớp luật YARA mức cao: " +
                                            ", ".join(m["rule"] for m in entry["yara"]))
            except Exception as e:  # noqa: BLE001
                result["errors"].append(f"YARA lỗi trên {item['filename']}: {e}")
        if check_vt and vt_client is not None and getattr(vt_client, "enabled", False):
            entry["vt"] = vt_client.lookup_file(entry["sha256"], limited=True)
            vt = entry["vt"]
            if vt["status"] == "ok" and vt["malicious"] >= 1:
                entry["risk"] = "high"
                entry["dangerous"] = True
                entry["reasons"].append(f"VirusTotal: {vt['malicious']} engine báo độc hại.")
        if out_dir is not None:
            target = out_dir / f"{entry['sha256']}_{safe_filename(item['filename'])}.quarantine"
            try:
                with open(target, "wb") as f:
                    f.write(data)
                entry["extracted_to"] = str(target)
            except OSError as e:
                result["errors"].append(f"Không ghi được {target.name}: {e}")
        result["files"].append(entry)

    result["count"] = len(result["files"])
    result["has_executable"] = any(f["is_executable"] for f in result["files"])
    result["has_script"] = any(f["is_script"] for f in result["files"])
    result["has_dangerous"] = any(f["dangerous"] for f in result["files"])
    result["has_macro_capable"] = any(f["macro_capable"] for f in result["files"])
    return result
