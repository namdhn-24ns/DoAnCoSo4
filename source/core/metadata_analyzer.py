"""Phân tích metadata, XMP, quyền, thống kê file và phát hiện metadata bất thường.

Giữ nguyên cấu trúc kết quả của bản 1.x (``file_system``, ``document_info``, ``structural_info``,
...) và bổ sung ``anomalies`` + ``edit_history`` phục vụ chấm điểm rủi ro.
"""
from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from ._compat import fitz
from .utils import find_pdf_header

MAX_STRING_LENGTH = 1000
MAX_PAGES_SAMPLED = 50

logger = logging.getLogger(__name__)

# PyMuPDF trả "PDF 1.7" (dấu cách); header thô là "PDF-1.7": chấp nhận cả hai.
PDF_VERSION_PATTERN = re.compile(r"PDF[-\s]*(\d+(?:\.\d+)?)", re.IGNORECASE)
PDFA_PART_PATTERN = re.compile(r"<pdfaid:part>([^<]*)</pdfaid:part>", re.IGNORECASE)
PDFA_CONFORMANCE_PATTERN = re.compile(r"<pdfaid:conformance>([^<]*)</pdfaid:conformance>", re.IGNORECASE)
PDFX_PATTERNS = [
    re.compile(r'pdfxid:GTS_PDFXVersion="([^"]*)"', re.IGNORECASE),
    re.compile(r"<pdfxid:GTS_PDFXVersion>([^<]*)</pdfxid:GTS_PDFXVersion>", re.IGNORECASE),
    re.compile(r'GTS_PDFXConformance="([^"]*)"', re.IGNORECASE),
    re.compile(r"<GTS_PDFXConformance>([^<]*)</GTS_PDFXConformance>", re.IGNORECASE),
]
_OFFENSIVE_TOOLS = re.compile(
    r"(?i)\b(metasploit|make-pdf|peepdf|pdf-parser|badpdf|empire|cobalt\s*strike|evilpdf|pdfexploit)\b")
_SCRIPT_IN_META = re.compile(r"(?i)(<script|javascript:|eval\s*\(|unescape\s*\(|powershell|cmd\.exe)")


def safe_get_attr(obj, attr_name, default="Not available", *args, **kwargs):
    try:
        value = getattr(obj, attr_name)
        return value(*args, **kwargs) if callable(value) else value
    except Exception as e:  # noqa: BLE001
        logger.debug("Không đọc được thuộc tính %s: %s", attr_name, e)
        return default


# ---------------------------------------------------------------- ngày tháng
def _parse_pdf_datetime(date_str) -> Optional[datetime]:
    """Phân tích ngày PDF dạng D:YYYYMMDDHHmmSSOHH'mm' (cho phép thiếu phần cuối)."""
    if not date_str or not isinstance(date_str, str):
        return None
    s = date_str.strip()
    if s.startswith("D:"):
        s = s[2:]
    m = re.match(r"^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(.*)$", s)
    if not m:
        return None
    year, month, day, hour, minute, second, rest = m.groups()
    try:
        tz = timezone.utc
        rest = (rest or "").strip().replace("'", "")
        tzm = re.match(r"^([+-])(\d{2})(\d{2})?", rest)
        if tzm:
            sign = 1 if tzm.group(1) == "+" else -1
            tz = timezone(timedelta(hours=sign * int(tzm.group(2)),
                                    minutes=sign * int(tzm.group(3) or 0)))
        return datetime(int(year), int(month or 1), int(day or 1), int(hour or 0),
                        int(minute or 0), int(second or 0), tzinfo=tz)
    except (ValueError, OverflowError):
        return None


def _parse_pdf_date(date_str) -> Optional[str]:
    dt = _parse_pdf_datetime(date_str)
    return str(dt) if dt else None


# ---------------------------------------------------------------- định dạng
def detect_pdf_format(doc, xmp_cache=None) -> dict:
    info = {"format": "PDF", "version": "Unknown", "is_pdfa": False, "is_pdfx": False,
            "pdfa_version": None, "pdfx_version": None}
    try:
        metadata = doc.metadata or {}
        if metadata.get("format"):
            info["format"] = metadata["format"]
            m = PDF_VERSION_PATTERN.search(metadata["format"])
            if m:
                info["version"] = f"PDF-{m.group(1)}"
        xmp = xmp_cache if xmp_cache is not None else doc.get_xml_metadata()
        if xmp:
            part = PDFA_PART_PATTERN.search(xmp)
            conf = PDFA_CONFORMANCE_PATTERN.search(xmp)
            if part or conf:
                info["is_pdfa"] = True
                if part and conf:
                    info["pdfa_version"] = f"PDF/A-{part.group(1)}{conf.group(1)}"
                elif part:
                    info["pdfa_version"] = f"PDF/A-{part.group(1)}"
            for pattern in PDFX_PATTERNS:
                m = pattern.search(xmp)
                if m:
                    info["is_pdfx"] = True
                    info["pdfx_version"] = m.group(1)
                    break
        for key, value in metadata.items():
            if "pdfa" in key.lower() or "pdf/a" in str(value).lower():
                info["is_pdfa"] = True
            elif "pdfx" in key.lower() or "pdf/x" in str(value).lower():
                info["is_pdfx"] = True
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi nhận diện định dạng PDF: %s", e)
    return info


def get_human_readable_file_permissions(mode: int) -> str:
    perms = []
    for i in range(3):
        perms.append(("r" if mode & (0o400 >> (i * 3)) else "-")
                     + ("w" if mode & (0o200 >> (i * 3)) else "-")
                     + ("x" if mode & (0o100 >> (i * 3)) else "-"))
    return "".join(perms)


def get_human_readable_pdf_permissions(perms) -> str:
    if perms is None or isinstance(perms, str):
        return "Not available"
    table = [
        (fitz.PDF_PERM_PRINT, "Print"), (fitz.PDF_PERM_MODIFY, "Modify"),
        (fitz.PDF_PERM_COPY, "Copy"), (fitz.PDF_PERM_ANNOTATE, "Annotate"),
        (fitz.PDF_PERM_FORM, "Fill Forms"), (fitz.PDF_PERM_ASSEMBLE, "Assemble"),
        (fitz.PDF_PERM_PRINT_HQ, "Print High Quality"),
    ]
    names = [name for flag, name in table if perms & flag]
    return ", ".join(names) if names else "No permissions"


def get_file_system_attributes(file_path: str, file_stats=None) -> dict:
    try:
        st = file_stats or os.stat(file_path)
        created_ts = st.st_birthtime if hasattr(st, "st_birthtime") else st.st_ctime
        fmt = lambda ts: f"{datetime.fromtimestamp(ts, tz=timezone.utc)} UTC"  # noqa: E731
        return {
            "size": f"{st.st_size} bytes",
            "created": fmt(created_ts),
            "last_modified": fmt(st.st_mtime),
            "last_accessed": fmt(st.st_atime),
            "permissions_octal": oct(st.st_mode)[-3:],
            "permissions_readable_octal": get_human_readable_file_permissions(st.st_mode),
        }
    except Exception as e:  # noqa: BLE001
        logger.error("Không đọc được thuộc tính hệ thống của %s: %s", file_path, e)
        err = "Error retrieving attribute"
        return {k: err for k in ("size", "created", "last_modified", "last_accessed",
                                 "permissions_octal", "permissions_readable_octal")}


# ---------------------------------------------------------------- trang & ID
def _analyze_pages(doc) -> dict:
    out = {"has_form_fields": False, "has_images": False, "has_text": False, "first_page_info": {}}
    try:
        if len(doc) == 0:
            return out
        first = doc[0]
        r = first.rect
        out["first_page_info"] = {
            "page_size": f"{r.width:.1f} x {r.height:.1f} pt",
            "page_rotation": safe_get_attr(first, "rotation", 0),
        }
        for index, page in enumerate(doc):
            if index >= MAX_PAGES_SAMPLED:
                break
            if not out["has_images"]:
                out["has_images"] = bool(safe_get_attr(page, "get_images", []))
            if not out["has_text"]:
                out["has_text"] = bool(str(safe_get_attr(page, "get_text", "")).strip())
            if not out["has_form_fields"]:
                for annot in (page.annots() or []):
                    if annot.type[1] == "Widget":
                        out["has_form_fields"] = True
                        break
            if out["has_images"] and out["has_text"] and out["has_form_fields"]:
                break
        if not out["has_form_fields"]:
            out["has_form_fields"] = bool(safe_get_attr(doc, "is_form_pdf", False))
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi phân tích trang: %s", e)
    return out


def _get_document_id(doc) -> str:
    try:
        if "ID" in doc.xref_get_keys(-1):
            _, value = doc.xref_get_key(-1, "ID")
            if value:
                hex_parts = re.findall(r"<([0-9a-fA-F]+)>", value)
                return hex_parts[0].upper() if hex_parts else value
    except Exception as e:  # noqa: BLE001
        logger.debug("Lỗi đọc trailer ID: %s", e)
    return "Not available"


# ---------------------------------------------------------------- bất thường
def _detect_anomalies(doc_info: dict, structural: dict, additional: dict, raw: Optional[bytes],
                      history: dict) -> list:
    anomalies = []

    def add(id_, severity, title, detail):
        anomalies.append({"id": id_, "severity": severity, "title": title, "detail": detail})

    created = _parse_pdf_datetime(doc_info.get("creationDate_raw"))
    modified = _parse_pdf_datetime(doc_info.get("modDate_raw"))
    now = datetime.now(timezone.utc)
    if created and modified and modified < created:
        add("META_DATE_INVERTED", "low", "Ngày sửa đổi sớm hơn ngày tạo",
            f"creationDate={created.isoformat()} > modDate={modified.isoformat()}: dấu hiệu chỉnh sửa metadata.")
    if (created and created > now + timedelta(days=1)) or (modified and modified > now + timedelta(days=1)):
        add("META_DATE_FUTURE", "low", "Ngày tạo/sửa nằm trong tương lai",
            "Đồng hồ máy tạo file sai hoặc metadata bị giả mạo.")
    text_fields = [str(doc_info.get(k, "")) for k in ("author", "creator", "producer", "title", "subject", "keywords")]
    tool_match = next((m.group(0) for t in text_fields if (m := _OFFENSIVE_TOOLS.search(t))), None)
    if tool_match:
        add("META_ATTACK_TOOL", "high", "Metadata nhắc tới công cụ tấn công",
            f"Phát hiện chuỗi '{tool_match}' trong metadata.")
    for key in ("author", "creator", "producer", "title", "subject", "keywords"):
        val = str(doc_info.get(key, ""))
        if len(val) > MAX_STRING_LENGTH:
            add("META_FIELD_OVERSIZE", "medium", f"Trường '{key}' dài bất thường",
                f"{len(val)} ký tự: có thể dùng để giấu payload.")
        if _SCRIPT_IN_META.search(val):
            add("META_SCRIPT_CONTENT", "high", f"Trường '{key}' chứa mã/lệnh",
                "Metadata chứa chuỗi giống script hoặc dòng lệnh.")
    if not any(doc_info.get(k) for k in ("author", "creator", "producer")):
        add("META_EMPTY", "low", "Không có thông tin tác giả/công cụ tạo",
            "File không khai báo creator/producer/author (phổ biến ở file sinh tự động).")
    if additional.get("is_repaired"):
        add("PDF_REPAIRED", "medium", "PDF phải được sửa chữa khi mở",
            "Cấu trúc xref/trailer hỏng: thường gặp ở file bị chỉnh sửa thủ công hoặc cố ý làm hỏng parser.")
    if history.get("incremental_updates", 0) >= 3:
        add("PDF_MANY_UPDATES", "medium", "Nhiều lần cập nhật tăng dần",
            f"{history['incremental_updates']} incremental update: nội dung có thể đã bị chèn thêm sau khi tạo.")
    elif history.get("incremental_updates", 0) >= 1:
        add("PDF_INCREMENTAL_UPDATE", "low", "Có cập nhật tăng dần (incremental update)",
            "File đã được lưu nối thêm; xem lịch sử chỉnh sửa.")
    if history.get("header_offset", 0) > 0:
        add("PDF_HEADER_OFFSET", "medium", "Header %PDF- không nằm ở byte đầu tiên",
            f"Header ở offset {history['header_offset']}: kỹ thuật polyglot/né bộ lọc.")
    if structural.get("is_encrypted"):
        add("PDF_ENCRYPTED", "low", "PDF được mã hoá",
            "Nội dung có thể che khỏi bộ quét; một số phân tích sâu bị hạn chế.")
    return anomalies


def _history(doc, raw: Optional[bytes]) -> dict:
    eofs = raw.count(b"%%EOF") if raw is not None else 0
    offset = max(find_pdf_header(raw[:1032]), 0) if raw else 0
    return {
        "version_count": safe_get_attr(doc, "version_count", 0) if doc is not None else 0,
        "eof_markers": eofs,
        "incremental_updates": max(0, eofs - 1),
        "header_offset": offset,
    }


# ---------------------------------------------------------------- hàm chính
def analyze_pdf_metadata(pdf_path: str, doc=None, file_stats=None, raw: Optional[bytes] = None) -> Optional[dict]:
    """Phân tích metadata. Truyền ``doc`` (fitz.Document đã mở) để tránh mở lại file.

    Trả về ``None`` nếu không đọc được tài liệu.
    """
    stats = file_stats
    if stats is None:
        try:
            stats = os.stat(pdf_path)
        except OSError:
            return None

    own_doc = False
    if doc is None:
        try:
            doc = fitz.open(pdf_path)
            own_doc = True
        except Exception as e:  # noqa: BLE001
            logger.error("Không mở được PDF để đọc metadata: %s", e)
            return None

    result = {"file_system": get_file_system_attributes(pdf_path, stats), "document_info": {},
              "structural_info": {}, "page_info": {}, "document_structure": {}, "content_info": {},
              "security_info": {}, "additional_properties": {}, "edit_history": {}, "anomalies": []}
    try:
        metadata = dict(doc.metadata or {})
        processed = dict(metadata)
        for field in ("creationDate", "modDate"):
            parsed = _parse_pdf_date(processed.get(field))
            if parsed:
                processed[field] = parsed
        info = {k: v for k, v in processed.items() if v}
        result["document_info"] = info

        xmp = None
        try:
            xmp = doc.get_xml_metadata()
        except Exception as e:  # noqa: BLE001
            logger.debug("Không đọc được XMP: %s", e)
        fmt = detect_pdf_format(doc, xmp)
        is_encrypted = bool(safe_get_attr(doc, "is_encrypted", False))
        permissions = safe_get_attr(doc, "permissions", None)

        structural = {
            "page_count": len(doc), "is_encrypted": is_encrypted, "is_pdfa": fmt["is_pdfa"],
            "is_pdfx": fmt["is_pdfx"], "file_format": fmt["format"], "pdf_version": fmt["version"],
            "permissions": get_human_readable_pdf_permissions(permissions),
            "has_xmp": bool(xmp),
        }
        if fmt["is_pdfa"] and fmt["pdfa_version"]:
            structural["pdfa_version"] = fmt["pdfa_version"]
        if fmt["is_pdfx"] and fmt["pdfx_version"]:
            structural["pdfx_version"] = fmt["pdfx_version"]
        result["structural_info"] = structural

        pages = _analyze_pages(doc)
        result["page_info"] = pages["first_page_info"]
        has_outline = bool(safe_get_attr(doc, "get_toc", []))
        result["document_structure"] = {"has_outline": has_outline, "has_bookmarks": has_outline,
                                        "has_form_fields": pages["has_form_fields"]}
        # has_javascript do javascript_detector điền sau (tránh phát hiện sai ở bản cũ)
        result["content_info"] = {"has_images": pages["has_images"], "has_text": pages["has_text"],
                                  "has_javascript": False}
        if is_encrypted:
            result["security_info"] = {"encryption_method": metadata.get("encryption") or "Not available",
                                       "permissions": structural["permissions"]}
        additional = {
            "document_id": _get_document_id(doc),
            "language": metadata.get("language", "Not available"),
            "page_mode": safe_get_attr(doc, "pagemode", "Not available"),
            "page_layout": safe_get_attr(doc, "pagelayout", "Not available"),
            "is_linearized": bool(safe_get_attr(doc, "is_fast_webaccess", False)),
            "is_repaired": bool(safe_get_attr(doc, "is_repaired", False)),
            "needs_password": bool(safe_get_attr(doc, "needs_pass", False)),
        }
        result["additional_properties"] = additional
        history = _history(doc, raw)
        result["edit_history"] = history
        # dùng ngày gốc (chưa định dạng) để so sánh
        detect_info = dict(info)
        detect_info["creationDate_raw"] = metadata.get("creationDate")
        detect_info["modDate_raw"] = metadata.get("modDate")
        result["anomalies"] = _detect_anomalies(detect_info, structural, additional, raw, history)
        return result
    except Exception as e:  # noqa: BLE001
        logger.error("Lỗi phân tích metadata: %s", e)
        return None
    finally:
        if own_doc:
            doc.close()
