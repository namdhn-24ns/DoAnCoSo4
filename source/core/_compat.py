"""Lớp tương thích PyMuPDF.

PyMuPDF >= 1.24 khuyến nghị ``import pymupdf``; ``import fitz`` bị đánh dấu deprecated.
Các phiên bản cũ chỉ có ``fitz``. Mọi module trong core/ import từ đây:

    from ._compat import fitz
"""
try:  # pragma: no cover - phụ thuộc phiên bản cài đặt
    import pymupdf as fitz
except ImportError:  # pragma: no cover
    import fitz  # type: ignore

__all__ = ["fitz"]
