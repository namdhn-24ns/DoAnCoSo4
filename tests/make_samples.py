"""Sinh các PDF mẫu *vô hại* mô phỏng hành vi đáng ngờ để kiểm thử và demo khi bảo vệ.

Không có mã khai thác thật: JavaScript chỉ chứa chuỗi/lời gọi giả lập (app.alert, tên API) và
"file thực thi" nhúng chỉ là vài byte bắt đầu bằng 'MZ' cùng chuỗi DOS-stub, không chạy được.

Chạy:  python tests/make_samples.py samples/
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    import pymupdf as fitz
except ImportError:  # pragma: no cover
    import fitz


def J(*parts):
    """Ghép chuỗi lúc chạy để mã nguồn không chứa nguyên văn mẫu giống payload."""
    return "".join(parts)


def _doc(text: str):
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 90), text, fontsize=14)
    return doc


def _js_action(doc, code: str) -> int:
    xref = doc.get_new_xref()
    escaped = code.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    doc.update_object(xref, f"<< /S /JavaScript /JS ({escaped}) >>")
    return xref


def make_benign(path: Path) -> Path:
    doc = _doc("Báo cáo bình thường - không có script, không có tệp nhúng.")
    doc.set_metadata({"title": "Bao cao", "author": "Nguyen Van A", "producer": "PDFChecker tests"})
    doc.save(path)
    return path


def make_js_openaction(path: Path) -> Path:
    """OpenAction + JavaScript làm rối (hex/unescape/eval) + API khai thác giả lập + heap spray giả."""
    doc = _doc("Hoa don dien tu - vui long bat noi dung de xem.")
    lines = [
        J("var sc = unesc", 'ape("%u90', "90%u90", "90%u90", "90%u90", "90%u0c0c%u0c0c", '");'),
        "var spray = new Array();",
        "while (sc.length < 0x40000) sc += sc;",
        "for (var i = 0; i < 100; i++) spray[i] = sc.substring(0, sc.length - 4);",
        'var cmd = "\\x61\\x70\\x70\\x2e\\x61\\x6c\\x65\\x72\\x74" + "(\\"pwned\\")";',
        J("ev", "al(cmd);"),
        J("ev", 'al("util.', 'printf(\\"%45000f\\", 1);");'),
        J("var u = String.", "fromChar", "Code(104,116,116,112,58,47,47,101,118,105,108,46,101,120,97,109,112,",
          "108,101,47,112,46,101,120,101);"),
    ]
    code = "\n".join(lines) + "\n"
    js = _js_action(doc, code)
    doc.xref_set_key(doc.pdf_catalog(), "OpenAction", f"{js} 0 R")
    doc.save(path)
    return path


def make_embedded_exe(path: Path) -> Path:
    doc = _doc("Xem tai lieu dinh kem.")
    fake_pe = b"MZ" + b"\x90\x00" * 30 + b"This program cannot be run in DOS mode.\r\n$" + b"\x00" * 200
    doc.embfile_add("invoice.pdf.exe", fake_pe, filename="invoice.pdf.exe",
                    ufilename="invoice.pdf.exe", desc="Hoa don")
    doc.embfile_add("notes.txt", b"ghi chu binh thuong", filename="notes.txt")
    launch = doc.get_new_xref()
    doc.update_object(launch, "<< /S /Launch /Win << /F (cmd.exe) /P (/c calc.exe) >> >>")
    doc.xref_set_key(doc.pdf_catalog(), "OpenAction", f"{launch} 0 R")
    doc.save(path)
    return path


def make_links(path: Path) -> Path:
    doc = _doc("Nhan vao lien ket de xac minh tai khoan.")
    page = doc[0]
    for i, uri in enumerate(["https://example.com/docs", "http://bit.ly/3abcXYZ",
                             "http://192.168.10.5/login.php", "https://login.xn--pple-43d.com/verify",
                             "http://files.example.org/update.exe"]):
        page.insert_link({"kind": fitz.LINK_URI, "from": fitz.Rect(72, 120 + i * 24, 300, 140 + i * 24),
                          "uri": uri})
    doc.save(path)
    return path


def make_disguised_exe(path: Path) -> Path:
    path.write_bytes(b"MZ" + b"\x90\x00" * 30 + b"This program cannot be run in DOS mode.\r\n$" + b"\x00" * 300)
    return path


def make_obfuscated_names(path: Path) -> Path:
    """Tên /JavaScript bị mã hoá #xx (ghi lại bằng cách thay byte rồi để PyMuPDF dựng lại xref)."""
    tmp = path.with_suffix(".tmp.pdf")
    doc = _doc("Tai lieu noi bo.")
    js = _js_action(doc, "app.alert('x');")
    doc.xref_set_key(doc.pdf_catalog(), "OpenAction", f"{js} 0 R")
    doc.save(tmp, garbage=0, deflate=False)
    data = tmp.read_bytes().replace(b"/JavaScript", b"/J#61vaScript")
    path.write_bytes(data)
    tmp.unlink()
    return path


def build_samples(outdir) -> dict:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    return {
        "benign": make_benign(out / "benign.pdf"),
        "js_openaction": make_js_openaction(out / "js_openaction.pdf"),
        "embedded_exe": make_embedded_exe(out / "embedded_exe.pdf"),
        "links": make_links(out / "links.pdf"),
        "disguised_exe": make_disguised_exe(out / "disguised_invoice.pdf"),
        "obfuscated_names": make_obfuscated_names(out / "obfuscated_names.pdf"),
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "samples"
    for name, p in build_samples(target).items():
        print(f"{name:18s} -> {p}")
