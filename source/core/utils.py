"""Tiện ích dùng chung. Viết lại hoàn toàn: bản cũ bị dán nhầm nội dung report_generator.

Không có print()/input() trong module này. ``get_confirmation`` nhận hàm hỏi (``ask``) do
CLI truyền vào, nhờ vậy core vẫn không phụ thuộc vào console.
"""
from __future__ import annotations

import math
import os
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

PDF_MAGIC = b"%PDF-"
PDF_HEADER_WINDOW = 1024  # Adobe chấp nhận header trong 1024 byte đầu
DEFAULT_MAX_FILE_MB = 100


# ---------------------------------------------------------------- thư mục dữ liệu
def data_dir() -> Path:
    """Thư mục lưu cache, lịch sử, cấu hình. Ghi đè bằng biến môi trường PDFCHECKER_HOME."""
    base = os.environ.get("PDFCHECKER_HOME")
    path = Path(base).expanduser() if base else Path.home() / ".pdfchecker"
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------------------------------------------------------------- magic bytes
def read_head(path: str, n: int = 4096) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def find_pdf_header(head: bytes) -> int:
    """Trả về offset của ``%PDF-`` trong cửa sổ 1024 byte đầu, hoặc -1."""
    return head[:PDF_HEADER_WINDOW + len(PDF_MAGIC)].find(PDF_MAGIC)


def validate_pdf_file(path: str, max_mb: int = DEFAULT_MAX_FILE_MB) -> Tuple[bool, str]:
    """Kiểm tra tồn tại, là file thường, đủ nhỏ và có magic bytes ``%PDF-``.

    Không dựa vào đuôi file: mã độc thường đổi đuôi. Trả về ``(ok, lý do)``.
    """
    try:
        p = Path(path)
        if not p.exists():
            return False, f"Không tìm thấy file: {path}"
        if not p.is_file():
            return False, f"Không phải file thường: {path}"
        size = p.stat().st_size
        if size == 0:
            return False, "File rỗng (0 byte)"
        if size > max_mb * 1024 * 1024:
            return False, f"File quá lớn ({human_size(size)}), giới hạn {max_mb} MB"
        if find_pdf_header(read_head(str(p), PDF_HEADER_WINDOW + 8)) < 0:
            return False, "Thiếu magic bytes %PDF- trong 1024 byte đầu: không phải PDF hợp lệ"
        return True, "OK"
    except OSError as e:
        return False, f"Lỗi đọc file: {e}"


# Chữ ký file (magic) dùng để nhận diện loại thật của file nhúng / file đổi đuôi.
_MAGIC_TABLE: List[Tuple[bytes, str, str, bool]] = [
    (b"MZ", "pe", "Windows PE (exe/dll/scr)", True),
    (b"\x7fELF", "elf", "Linux ELF executable", True),
    (b"\xcf\xfa\xed\xfe", "macho", "macOS Mach-O executable", True),
    (b"\xca\xfe\xba\xbe", "macho-fat/java", "Mach-O universal hoặc Java class", True),
    (b"%PDF-", "pdf", "PDF document", False),
    (b"PK\x03\x04", "zip", "ZIP / OOXML / JAR", False),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE2 (doc/xls/ppt/msi)", False),
    (b"{\\rtf", "rtf", "RTF document", False),
    (b"Rar!", "rar", "RAR archive", False),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", False),
    (b"MSCF", "cab", "Cabinet archive", False),
    (b"\x89PNG", "png", "PNG image", False),
    (b"\xff\xd8\xff", "jpeg", "JPEG image", False),
    (b"GIF8", "gif", "GIF image", False),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows shortcut (.lnk)", True),
    (b"CWS", "swf", "Flash SWF (nén)", True),
    (b"FWS", "swf", "Flash SWF", True),
]

_SCRIPT_HINTS = re.compile(
    rb"(?i)(powershell|cmd\.exe|wscript|cscript|<script|function\s*\(|var\s+\w+\s*=|"
    rb"@echo\s+off|Sub\s+\w+\(|Set\s+\w+\s*=\s*CreateObject|#!/)"
)


def sniff_file_type(head: bytes) -> Dict[str, object]:
    """Nhận diện loại file theo nội dung (không theo đuôi)."""
    for sig, kind, label, executable in _MAGIC_TABLE:
        if head.startswith(sig):
            return {"kind": kind, "label": label, "executable": executable}
    stripped = head[:2048]
    if stripped:
        printable = sum(1 for b in stripped if 32 <= b < 127 or b in (9, 10, 13))
        if printable / len(stripped) > 0.9:
            if _SCRIPT_HINTS.search(stripped):
                return {"kind": "script", "label": "Script / văn bản có mã", "executable": True}
            return {"kind": "text", "label": "Văn bản thuần", "executable": False}
    return {"kind": "unknown", "label": "Dữ liệu nhị phân không xác định", "executable": False}


# ---------------------------------------------------------------- entropy
def shannon_entropy(data: bytes) -> float:
    """Shannon entropy theo bit/byte trong khoảng [0, 8]."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ---------------------------------------------------------------- xử lý chuỗi
_UNSAFE = re.compile(r"[^A-Za-z0-9._ -]")


def safe_filename(name: str, default: str = "file", max_len: int = 80) -> str:
    """Tên file an toàn cho Windows/Linux (bỏ dấu, ký tự đặc biệt, đường dẫn)."""
    name = os.path.basename(str(name or "")).strip()
    name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    name = _UNSAFE.sub("_", name).strip(" ._")
    return (name[:max_len] or default)


def strip_diacritics(text: str) -> str:
    """Bỏ dấu tiếng Việt (dùng khi không tìm được font Unicode để xuất PDF)."""
    text = str(text).replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")


def truncate(text: object, limit: int, suffix: str = "...") -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= limit else s[: max(0, limit - len(suffix))] + suffix


_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(text: object, limit: Optional[int] = None) -> str:
    """Loại ký tự điều khiển, tuỳ chọn cắt độ dài."""
    s = _CTRL.sub("", "" if text is None else str(text))
    return truncate(s, limit) if limit else s


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"  # pragma: no cover


def mask_secret(secret: str, keep: int = 8) -> str:
    if not secret or len(secret) <= keep * 2:
        return "*" * 8
    return f"{secret[:keep]}{'*' * (len(secret) - keep * 2)}{secret[-keep:]}"


# ---------------------------------------------------------------- thu thập file
def collect_pdf_files(target: str, recursive: bool = True, by_magic: bool = False,
                      limit: int = 5000) -> List[Path]:
    """Trả về danh sách PDF từ một file hoặc một thư mục (quét hàng loạt).

    ``by_magic=True`` đọc magic bytes của mọi file (chậm hơn nhưng bắt được PDF đổi đuôi).
    """
    p = Path(target).expanduser()
    if p.is_file():
        return [p]
    if not p.is_dir():
        return []
    out: List[Path] = []
    it: Iterable[Path] = p.rglob("*") if recursive else p.glob("*")
    for f in sorted(it):
        if len(out) >= limit:
            break
        try:
            if not f.is_file():
                continue
            if f.suffix.lower() == ".pdf":
                out.append(f)
            elif by_magic and find_pdf_header(read_head(str(f), PDF_HEADER_WINDOW + 8)) >= 0:
                out.append(f)
        except OSError:
            continue
    return out


# ---------------------------------------------------------------- xác nhận (CLI)
def get_confirmation(prompt: str, ask: Callable[[str], str], default: bool = False) -> bool:
    """Hỏi có/không. ``ask`` do lớp CLI truyền vào (ví dụ ``input``).

    Core không tự gọi ``input()``; nếu ``ask`` ném EOFError/KeyboardInterrupt thì coi như
    trả lời mặc định.
    """
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        try:
            answer = ask(prompt.rstrip() + suffix).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return default
        if not answer:
            return default
        if answer in ("y", "yes", "c", "co", "có"):
            return True
        if answer in ("n", "no", "k", "khong", "không"):
            return False
