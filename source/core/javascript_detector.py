"""Phát hiện JavaScript trong PDF (XRef, Page, Form, Annotation, OpenAction, Names, XFA).

So với bản 1.x:
* Duyệt object bằng khoá (``/JS``) thay vì tìm chuỗi con ("/JS" in obj) nên không bắt nhầm ``/JSON``.
* Xác định *cơ chế kích hoạt* (OpenAction, Additional Action, Named JavaScript, Form Field...)
  bằng cách lần ngược cây tham chiếu về Catalog; từ đó biết mã có tự chạy khi mở file không.
* Mỗi đoạn mã được giải mã tĩnh (``deobfuscator``), trích IoC, đối chiếu API khai thác đã biết.
* Không có print(); trả về dict thuần JSON.
"""
from __future__ import annotations

import hashlib
import logging
import re
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

from ._compat import fitz
from .deobfuscator import analyze_code

MAX_JS_CONTENT_SIZE = 50_000
PREVIEW_CONTENT_SIZE = 500
MAX_EXTRACTION_ERRORS = 10
MAX_JS_SOURCES = 200
MAX_PARENT_DEPTH = 6

logger = logging.getLogger(__name__)

_REF_RE = re.compile(r"(\d+)\s+0\s+R")
_RAW_JS_LITERAL = re.compile(rb"/JS\s*\(((?:\\.|[^\\()]|\((?:\\.|[^\\()])*\))*)\)", re.S)
_RAW_JS_HEX = re.compile(rb"/JS\s*<([0-9A-Fa-f\s]+)>")
_XFA_SCRIPT = re.compile(r"<script[^>]*>(.*?)</script>", re.S | re.I)

OBFUSCATION_PATTERNS = [
    (re.compile(r"String\.fromCharCode\("), "String.fromCharCode("),
    (re.compile(r"\beval\s*\("), "eval("),
    (re.compile(r"\bunescape\s*\("), "unescape("),
    (re.compile(r"\\x[0-9a-fA-F]{2}"), r"\xNN"),
    (re.compile(r"\\u[0-9a-fA-F]{4}"), r"\uNNNN"),
    (re.compile(r"(?:%[0-9a-fA-F]{2}){8,}"), "%NN (chuỗi percent dài)"),
]
LONG_STRING_PATTERN = re.compile(r'"[^"]{100,}"|\'[^\']{100,}\'')

HIGH_SEVERITY_KEYWORDS = ("eval", "exploit", "shellcode", "ActiveXObject", "Shell.Application",
                          "this.exportDataObject", "this.mailDoc", "Collab.collectEmailInfo")
MEDIUM_SEVERITY_KEYWORDS = ("unescape", "fromCharCode", "document.write", "WScript.Shell", "payload",
                            "CVE-", "overflow", "heap", "spray", "ROP", "gadget", "bypass",
                            "app.launchURL", "app.execMenuItem", "Collab.storeData")


def _kw_regex(keyword: str) -> re.Pattern:
    # Ranh giới từ để 'heap' không khớp 'cheap', 'ROP' không khớp 'property'
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(keyword) + r"(?![A-Za-z0-9_])", re.I)


_HIGH_RX = [(k, _kw_regex(k)) for k in HIGH_SEVERITY_KEYWORDS]
_MED_RX = [(k, _kw_regex(k)) for k in MEDIUM_SEVERITY_KEYWORDS]


# ---------------------------------------------------------------- giải mã chuỗi PDF thô
_PDF_ESC = re.compile(rb"\\([nrtbf()\\]|[0-7]{1,3}|\r\n|\r|\n)")


def unescape_pdf_string(raw: bytes) -> str:
    """Giải mã chuỗi literal PDF ``( ... )`` (escape \\n, \\(, \\ddd...)."""
    simple = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f",
              b"(": b"(", b")": b")", b"\\": b"\\"}

    def rep(m: re.Match) -> bytes:
        g = m.group(1)
        if g in simple:
            return simple[g]
        if g[:1].isdigit():
            return bytes([int(g, 8) & 0xFF])
        return b""
    data = _PDF_ESC.sub(rep, raw)
    return _decode_text(data)


def _decode_text(data: bytes) -> str:
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        try:
            return data.decode("utf-16", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    return data.decode("utf-8", errors="replace") if _looks_utf8(data) else data.decode("latin-1")


def _looks_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


# ---------------------------------------------------------------- kết quả
class JSFindings:
    def __init__(self) -> None:
        self.sources: List[dict] = []
        self.errors: List[str] = []
        self._hashes: Set[Tuple[str, Optional[int]]] = set()

    def add_error(self, msg: str) -> None:
        if len(self.errors) < MAX_EXTRACTION_ERRORS:
            self.errors.append(msg)

    def add(self, source: str, location: str, code: str, xref: Optional[int],
            trigger: str, auto_execute: bool) -> None:
        if not code or not code.strip() or len(self.sources) >= MAX_JS_SOURCES:
            return
        truncated = len(code) > MAX_JS_CONTENT_SIZE
        full = code[:MAX_JS_CONTENT_SIZE] + ("... [Đã cắt bớt nội dung]" if truncated else "")
        digest = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        if (digest, xref) in self._hashes:
            return
        self._hashes.add((digest, xref))
        analysis = analyze_code(full)
        preview = full[:PREVIEW_CONTENT_SIZE] + ("..." if len(full) > PREVIEW_CONTENT_SIZE else "")
        self.sources.append({
            "id": len(self.sources) + 1, "source": source, "location": location, "xref": xref,
            "trigger": trigger, "auto_execute": auto_execute,
            "content": preview, "full_content": full, "size": len(code), "truncated": truncated,
            "sha256": digest,
            "deobfuscated": analysis["deobfuscated"], "deobfuscation": {
                "changed": analysis["changed"], "layers": analysis["layers"],
                "techniques": analysis["techniques"], "shellcode_like": analysis["shellcode_like"]},
            "iocs": analysis["iocs"], "dangerous_apis": analysis["dangerous_apis"],
            "heap_spray": analysis["heap_spray"],
        })

    def to_dict(self) -> dict:
        patterns = _analyze_suspicious_patterns(self.sources)
        return {
            "has_javascript": bool(self.sources),
            "javascript_count": len(self.sources),
            "javascript_sources": self.sources,
            "suspicious_patterns": patterns,
            "auto_execute": any(s["auto_execute"] for s in self.sources),
            "obfuscated": any(s["deobfuscation"]["changed"] for s in self.sources),
            "known_exploit_apis": sorted({a["api"] for s in self.sources for a in s["dangerous_apis"]
                                          if a["severity"] == "high"}),
            "heap_spray": any(s["heap_spray"] for s in self.sources),
            "extraction_errors": self.errors,
        }


# ---------------------------------------------------------------- phân loại nguồn kích hoạt
def _build_parent_map(doc) -> Tuple[Dict[int, Set[int]], Dict[int, str]]:
    parents: Dict[int, Set[int]] = defaultdict(set)
    texts: Dict[int, str] = {}
    for xref in range(1, doc.xref_length()):
        try:
            obj = doc.xref_object(xref)
        except Exception:  # noqa: BLE001
            continue
        texts[xref] = obj
        for m in _REF_RE.finditer(obj):
            child = int(m.group(1))
            if child != xref:
                parents[child].add(xref)
    return parents, texts


def _key_referencing(text: str, child: int) -> Optional[str]:
    m = re.search(r"/([A-Za-z0-9]+)\s*(?:\[[^\]]*?)?\b" + str(child) + r"\s+0\s+R", text)
    return m.group(1) if m else None


def _classify(xref: int, parents, texts, root: Optional[int]) -> Tuple[str, str, bool, str]:
    """Trả về (source, trigger, auto_execute, mô tả vị trí) bằng cách lần ngược về Catalog."""
    seen = {xref}
    frontier = [xref]
    child_of: Dict[int, int] = {}
    candidates: Dict[str, str] = {}
    for _ in range(MAX_PARENT_DEPTH):
        nxt = []
        for node in frontier:
            for p in parents.get(node, ()):
                if p in seen:
                    continue
                seen.add(p)
                child_of[p] = node
                nxt.append(p)
                text = texts.get(p, "")
                key = _key_referencing(text, node)
                if p == root:
                    if key == "OpenAction":
                        candidates["open"] = f"Catalog /OpenAction (XRef {xref})"
                    elif key == "AA":
                        candidates["docaa"] = "Catalog /AA"
                    elif key == "Names":
                        candidates["names"] = "Names tree /JavaScript"
                    continue
                if "/Subtype /Widget" in text or "/Subtype/Widget" in text:
                    name = ""
                    mt = re.search(r"/T\s*\(([^)]*)\)", text)
                    if mt:
                        name = f", field '{mt.group(1)}'"
                    candidates["widget"] = f"Form field (XRef {p}{name})"
                elif "/Type /Page" in text and "/Type /Pages" not in text:
                    candidates["page"] = f"Page object (XRef {p})"
                elif "/Subtype /Link" in text or "/Subtype/Link" in text:
                    candidates["annot"] = f"Link annotation (XRef {p})"
                elif "/Subtype" in text and "/Rect" in text:
                    candidates["annot"] = f"Annotation (XRef {p})"
        frontier = nxt
        if not frontier:
            break
    if "open" in candidates:
        return "Open Action", "OpenAction", True, candidates["open"]
    if "names" in candidates:
        return "Document Catalog", "Named JavaScript", True, candidates["names"]
    if "docaa" in candidates:
        return "Document Catalog", "Document Additional Action", True, candidates["docaa"]
    if "widget" in candidates:
        return "Form Field", "Form field event", False, candidates["widget"]
    if "page" in candidates:
        return "Page Action", "Page Additional Action", False, candidates["page"]
    if "annot" in candidates:
        return "Annotation", "Annotation action", False, candidates["annot"]
    return "Document Catalog", "Unreferenced / không rõ", False, f"XRef {xref}"


def _catalog_xref(doc) -> Optional[int]:
    try:
        return int(doc.pdf_catalog())
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- trích mã từ object
def _js_from_xref(doc, xref: int) -> Optional[str]:
    """Đọc giá trị khoá /JS của object (chuỗi literal, chuỗi hex hoặc stream gián tiếp)."""
    kind, value = doc.xref_get_key(xref, "JS")
    if kind == "string":
        return value
    if kind == "xref":
        try:
            target = int(value.split()[0])
        except (ValueError, IndexError):
            return None
        if doc.xref_is_stream(target):
            data = doc.xref_stream(target) or b""
            return _decode_text(data)
        text = doc.xref_object(target).strip()
        if text.startswith("("):
            return unescape_pdf_string(text[1:-1].encode("latin-1", "replace"))
        if text.startswith("<") and not text.startswith("<<"):
            try:
                return _decode_text(bytes.fromhex(re.sub(r"\s", "", text.strip("<>"))))
            except ValueError:
                return None
    return None


def _scan_xrefs(doc, findings: JSFindings) -> None:
    parents, texts = _build_parent_map(doc)
    root = _catalog_xref(doc)
    for xref in range(1, doc.xref_length()):
        try:
            if "JS" not in doc.xref_get_keys(xref):
                continue
            code = _js_from_xref(doc, xref)
            if not code:
                continue
            source, trigger, auto, location = _classify(xref, parents, texts, root)
            findings.add(source, location, code, xref, trigger, auto)
        except Exception as e:  # noqa: BLE001
            logger.debug("Lỗi XRef %s: %s", xref, e)
            findings.add_error(f"XRef {xref}: {e}")


def _scan_xfa(doc, findings: JSFindings) -> None:
    for xref in range(1, doc.xref_length()):
        try:
            if not doc.xref_is_stream(xref):
                continue
            head = (doc.xref_stream(xref) or b"")[:400000]
            if b"<script" not in head.lower() or (b"xfa" not in head.lower() and b"<template" not in head.lower()):
                continue
            text = head.decode("utf-8", errors="replace")
            for m in _XFA_SCRIPT.finditer(text):
                findings.add("XFA Script", f"XFA stream (XRef {xref})", m.group(1).strip(), xref,
                             "XFA event", False)
        except Exception as e:  # noqa: BLE001
            logger.debug("Lỗi XFA %s: %s", xref, e)


def _scan_raw(raw: bytes, findings: JSFindings) -> None:
    """Dự phòng: tìm /JS trong byte thô (PDF hỏng không mở được hoặc parser bỏ sót)."""
    known = {s["sha256"] for s in findings.sources}
    for m in _RAW_JS_LITERAL.finditer(raw):
        code = unescape_pdf_string(m.group(1))
        if hashlib.sha256(code.encode("utf-8", "replace")).hexdigest() not in known:
            findings.add("Raw scan", f"offset {m.start()}", code, None, "Không rõ (quét byte thô)", False)
    for m in _RAW_JS_HEX.finditer(raw):
        try:
            code = _decode_text(bytes.fromhex(re.sub(rb"\s", b"", m.group(1)).decode()))
        except ValueError:
            continue
        if hashlib.sha256(code.encode("utf-8", "replace")).hexdigest() not in known:
            findings.add("Raw scan", f"offset {m.start()} (hex)", code, None, "Không rõ (quét byte thô)", False)


# ---------------------------------------------------------------- mẫu đáng ngờ
def _analyze_suspicious_patterns(sources: List[dict]) -> List[dict]:
    out: List[dict] = []
    for s in sources:
        original = s.get("full_content", "")
        deob = s.get("deobfuscated", "")
        loc = s.get("location", "Unknown")
        sid = s.get("id")
        for text, tag in ((original, ""), (deob if deob != original else "", " (sau giải mã)")):
            if not text:
                continue
            for keyword, rx in _HIGH_RX:
                if rx.search(text):
                    out.append({"type": "Suspicious Keyword" + tag, "pattern": keyword, "location": loc,
                                "severity": "High", "source_id": sid})
            for keyword, rx in _MED_RX:
                if rx.search(text):
                    out.append({"type": "Suspicious Keyword" + tag, "pattern": keyword, "location": loc,
                                "severity": "Medium", "source_id": sid})
        for rx, label in OBFUSCATION_PATTERNS:
            if rx.search(original):
                out.append({"type": "Obfuscation Pattern", "pattern": label, "location": loc,
                            "severity": "High", "source_id": sid})
        longs = LONG_STRING_PATTERN.findall(original)
        if longs:
            out.append({"type": "Long String", "pattern": f"Chuỗi dài {len(longs[0])} ký tự",
                        "location": loc, "severity": "Medium", "source_id": sid})
    # loại trùng
    seen, unique = set(), []
    for p in out:
        key = (p["type"], p["pattern"], p["source_id"])
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


# ---------------------------------------------------------------- hàm chính
def extract_javascript_from_pdf(pdf_path: Optional[str] = None, doc=None, raw: Optional[bytes] = None) -> dict:
    """Phát hiện toàn bộ JavaScript. Truyền ``doc``/``raw`` đã có để tránh đọc lại file."""
    findings = JSFindings()
    own_doc = False
    try:
        if doc is None and pdf_path:
            try:
                doc = fitz.open(pdf_path)
                own_doc = True
            except Exception as e:  # noqa: BLE001
                findings.add_error(f"Không mở được PDF bằng PyMuPDF: {e}")
        if raw is None and pdf_path:
            try:
                with open(pdf_path, "rb") as f:
                    raw = f.read()
            except OSError as e:
                findings.add_error(f"Không đọc được file: {e}")
        if doc is not None:
            try:
                _scan_xrefs(doc, findings)
                _scan_xfa(doc, findings)
            except Exception as e:  # noqa: BLE001
                findings.add_error(f"Lỗi quét JavaScript: {e}")
        if raw and (doc is None or not findings.sources) and (b"/JS" in raw):
            _scan_raw(raw, findings)
    finally:
        if own_doc and doc is not None:
            doc.close()
    return findings.to_dict()
