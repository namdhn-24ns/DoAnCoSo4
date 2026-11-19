"""Xuất báo cáo đa định dạng từ kết quả phân tích.

* PDF  - ReportLab/platypus: bảng biểu, đồng hồ điểm rủi ro, huy hiệu High/Medium/Low, tông
         trắng kem - cam đất. Chọn ReportLab thay vì WeasyPrint vì cài bằng pip thuần trên
         Windows (WeasyPrint cần thêm GTK/Pango).
* HTML - template Jinja2 độc lập (CSS nhúng, mở offline được).
* JSON - lược đồ ổn định để nạp vào SIEM/SOAR.

Báo cáo mặc định được ghi vào thư mục ``reports/`` (không ghi cạnh file nghi ngờ để không đổi
mtime của thư mục chứa chứng cứ).
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Optional, Tuple
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from .hash_checker import calculate_file_hashes
from .utils import clean_text, safe_filename, strip_diacritics, truncate

logger = logging.getLogger(__name__)

FORMATS = ("pdf", "html", "json")
VERDICT_COLOR = {"SAFE": "#4F8A5B", "SUSPICIOUS": "#C98A2B", "MALICIOUS": "#B5473A"}
SEV_COLOR = {"high": "#B5473A", "medium": "#C98A2B", "low": "#7A8F5B", "info": "#8A8780"}
SEV_LABEL = {"high": "Cao", "medium": "Trung bình", "low": "Thấp", "info": "Thông tin"}

PALETTE = {"bg": "#FAF9F5", "card": "#FFFFFF", "line": "#E6E4DD", "ink": "#1F1E1D",
           "muted": "#6B6A66", "accent": "#D97757", "accent_dark": "#C96442", "code": "#F7F5EF"}


# ---------------------------------------------------------------- tiện ích chung
def unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    for i in range(1, 10000):
        candidate = path.with_name(f"{path.stem}_{i}{path.suffix}")
        if not candidate.exists():
            return candidate
    raise OSError("Không tạo được tên file báo cáo duy nhất")


def default_report_path(result: dict, fmt: str, out_dir: Optional[str] = None) -> Path:
    stem = safe_filename(Path(result["file"]["name"]).stem, "pdf")
    directory = Path(out_dir) if out_dir else Path.cwd() / "reports"
    directory.mkdir(parents=True, exist_ok=True)
    return unique_path(directory / f"{stem}_report.{fmt}")


def _with_operator(result: dict, operator: Optional[str]) -> dict:
    if operator:
        result = dict(result)
        result["operator"] = truncate(operator, 100)
    return result


# ---------------------------------------------------------------- JSON
def render_json(result: dict) -> str:
    risk = result.get("risk") or {}
    doc = {
        "schema_version": SCHEMA_VERSION,
        "report": {"tool": TOOL_NAME, "version": __version__,
                   "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")},
        "event": {"kind": "alert", "category": "malware", "type": "pdf-static-analysis",
                  "risk_score": risk.get("score"), "verdict": risk.get("verdict"),
                  "severity": {"MALICIOUS": "high", "SUSPICIOUS": "medium"}.get(risk.get("verdict"), "low")},
        "file": {"name": result["file"]["name"], "size": result["file"]["size"],
                 "hash": {k.lower().replace("-", ""): v for k, v in (result.get("hashes") or {}).items()}},
        "iocs": result.get("iocs"),
        "indicators": risk.get("indicators"),
        "analysis": result,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- HTML
@lru_cache(maxsize=1)
def _jinja_env() -> Environment:
    return Environment(loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
                       autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)


def render_html(result: dict, defang: bool = True) -> str:
    risk = result["risk"]
    return _jinja_env().get_template("report.html.j2").render(
        r=_Obj(result), defang=defang, sev_label=SEV_LABEL,
        verdict_color=VERDICT_COLOR[risk["verdict"]], gauge_len=round(risk["score"] / 100 * 251.3, 1))


class _Obj(dict):
    """dict cho phép truy cập thuộc tính trong Jinja (r.file.name) và .items()."""

    def __getattr__(self, item):
        try:
            value = self[item]
        except KeyError:
            return None
        return _Obj(value) if isinstance(value, dict) else value

    def __getitem__(self, item):
        value = dict.__getitem__(self, item)
        return _Obj(value) if isinstance(value, dict) else value


# ---------------------------------------------------------------- PDF (ReportLab)
_FONT_SPECS = {
    "sans": [("segoeui.ttf", "segoeuib.ttf"), ("arial.ttf", "arialbd.ttf"),
             ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf"), ("NotoSans-Regular.ttf", "NotoSans-Bold.ttf"),
             ("Arial.ttf", "Arial Bold.ttf")],
    "serif": [("georgia.ttf", "georgiab.ttf"), ("DejaVuSerif.ttf", "DejaVuSerif-Bold.ttf"),
              ("NotoSerif-Regular.ttf", "NotoSerif-Bold.ttf")],
    "mono": [("consola.ttf", "consolab.ttf"), ("DejaVuSansMono.ttf", "DejaVuSansMono-Bold.ttf"),
             ("cour.ttf", "courbd.ttf"), ("Menlo.ttc", None)],
}
_VI_PROBE = "ệưđơ"


def _font_dirs():
    here = Path(__file__).resolve().parents[1] / "assets" / "fonts"
    dirs = [here, Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts", Path("/usr/share/fonts"),
            Path("/usr/local/share/fonts"), Path("/Library/Fonts"), Path("/System/Library/Fonts"),
            Path.home() / ".fonts", Path.home() / ".local/share/fonts"]
    return [d for d in dirs if d.is_dir()]


def _find_file(name: str) -> Optional[Path]:
    for d in _font_dirs():
        direct = d / name
        if direct.exists():
            return direct
        try:
            for hit in d.rglob(name):
                return hit
        except OSError:
            continue
    return None


@lru_cache(maxsize=1)
def _register_fonts() -> Tuple[dict, bool]:
    """Đăng ký font Unicode hỗ trợ tiếng Việt; trả về (tên font, có_unicode)."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    names = {"sans": "Helvetica", "sans_b": "Helvetica-Bold", "serif": "Helvetica-Bold",
             "mono": "Courier"}
    unicode_ok = True
    for role, candidates in _FONT_SPECS.items():
        done = False
        for regular, bold in candidates:
            rp = _find_file(regular)
            if not rp:
                continue
            try:
                reg_name = f"PC-{role}"
                font = TTFont(reg_name, str(rp))
                if not all(ord(c) in font.face.charToGlyph for c in _VI_PROBE):
                    continue
                pdfmetrics.registerFont(font)
                names[role] = reg_name
                if bold and (bp := _find_file(bold)):
                    bold_name = f"PC-{role}-b"
                    pdfmetrics.registerFont(TTFont(bold_name, str(bp)))
                    names[f"{role}_b"] = bold_name
                else:
                    names[f"{role}_b"] = reg_name
                done = True
                break
            except Exception as e:  # noqa: BLE001
                logger.debug("Không nạp được font %s: %s", regular, e)
        if not done and role in ("sans", "mono"):
            unicode_ok = False
    if names["serif"] == "Helvetica-Bold":
        names["serif"] = names.get("serif_b", names["sans_b"])
    return names, unicode_ok


def render_pdf(result: dict, out_path: str, defang: bool = True) -> str:
    from reportlab.graphics.shapes import Drawing, String, Wedge
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, Paragraph, Preformatted, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

    fonts, unicode_ok = _register_fonts()
    C = {k: colors.HexColor(v) for k, v in PALETTE.items()}

    def T(text) -> str:
        s = clean_text(text)
        return escape(s if unicode_ok else strip_diacritics(s))

    base = ParagraphStyle("base", fontName=fonts["sans"], fontSize=9, leading=12.5, textColor=C["ink"])
    small = ParagraphStyle("small", parent=base, fontSize=8, leading=11, textColor=C["muted"])
    mono = ParagraphStyle("mono", parent=base, fontName=fonts["mono"], fontSize=7.5, leading=10)
    h1 = ParagraphStyle("h1", parent=base, fontName=fonts["serif"], fontSize=22, leading=26)
    h2 = ParagraphStyle("h2", parent=base, fontName=fonts["serif"], fontSize=14, leading=18,
                        spaceBefore=14, spaceAfter=6, textColor=C["accent_dark"])
    badge = ParagraphStyle("badge", parent=base, fontName=fonts["sans_b"], fontSize=7.5, leading=9,
                           textColor=colors.white, alignment=TA_CENTER)
    P = lambda text, style=base: Paragraph(T(text), style)  # noqa: E731
    def PM(text):
        """Font mono chỉ cho nội dung ASCII (hash, URL, mã); chữ có dấu dùng font sans."""
        return Paragraph(T(text), mono if str(text).isascii() else small)

    risk = result["risk"]
    vcolor = colors.HexColor(VERDICT_COLOR[risk["verdict"]])
    story = []

    def table(data, widths, header=True, sev_cols=(), zebra=False):
        t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
        style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTNAME", (0, 0), (-1, -1), fonts["sans"]),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.4, C["line"]),
                 ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                 ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F1EA"))]
        t.setStyle(TableStyle(style))
        return t

    def sev_badge(sev: str):
        t = Table([[Paragraph(T(SEV_LABEL.get(sev, sev)), badge)]], colWidths=[17 * mm])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEV_COLOR.get(sev, "#8A8780"))),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                               ("ROUNDEDCORNERS", [4, 4, 4, 4])]))
        return t

    def code_block(text: str, max_lines: int = 40, width: int = 92):
        lines = []
        for raw in clean_text(text).replace("\t", "  ").splitlines() or [""]:
            raw = raw if unicode_ok else strip_diacritics(raw)
            while len(raw) > width:
                lines.append(raw[:width])
                raw = raw[width:]
            lines.append(raw)
        if len(lines) > max_lines:
            lines = lines[:max_lines] + ["... (đã cắt bớt)" if unicode_ok else "... (da cat bot)"]
        pre = Preformatted("\n".join(lines), ParagraphStyle("pre", parent=mono, fontSize=6.8, leading=8.6))
        box = Table([[pre]], colWidths=[174 * mm])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C["code"]), ("BOX", (0, 0), (-1, -1), 0.4, C["line"]),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        return box

    # --- tiêu đề
    story += [P("Báo cáo phân tích PDF", h1),
              P(f"{result['file']['name']} - PDFChecker {result['tool']['version']} - {result['scanned_at']} UTC"
                + (f" - người thực hiện: {result['operator']}" if result.get("operator") else ""), small),
              Spacer(1, 10)]

    # --- đồng hồ điểm + kết luận
    g = Drawing(150, 88)
    g.add(Wedge(75, 12, 62, 0, 180, radius1=46, fillColor=colors.HexColor("#EEEBE3"), strokeColor=None))
    val = max(0.0, min(180.0, risk["score"] / 100 * 180))
    if val > 0:
        g.add(Wedge(75, 12, 62, 180 - val, 180, radius1=46, fillColor=vcolor, strokeColor=None))
    g.add(String(75, 30, str(risk["score"]), fontName=fonts["serif"], fontSize=28, textAnchor="middle",
                 fillColor=C["ink"]))
    g.add(String(75, 16, "/ 100", fontName=fonts["sans"], fontSize=8, textAnchor="middle", fillColor=C["muted"]))
    verdict_tbl = Table([[Paragraph(T(f"{risk['verdict']} - {risk['verdict_vi']}"),
                                    ParagraphStyle("vb", parent=badge, fontSize=9.5, leading=12))]],
                        colWidths=[58 * mm])
    verdict_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), vcolor), ("TOPPADDING", (0, 0), (-1, -1), 4),
                                     ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    right = [verdict_tbl, Spacer(1, 6), P(risk["summary"]),
             P(f"{risk['high_count']} chỉ báo mức cao - {risk['medium_count']} trung bình - {risk['low_count']} thấp", small)]
    for o in risk.get("overrides", []):
        right.append(P("Luật nâng mức: " + o, small))
    hero = Table([[g, right]], colWidths=[55 * mm, 119 * mm])
    hero.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, C["line"]), ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                              ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                              ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    story.append(hero)

    # --- IoCs
    story.append(P("Chỉ báo rủi ro (IoCs)", h2))
    if risk["indicators"]:
        rows = [[P("Mức độ", small), P("Chỉ báo", small), P("Chi tiết / bằng chứng", small), P("Điểm", small)]]
        for ind in risk["indicators"][:60]:
            detail = ind["detail"] + (f"\n{ind['evidence']}" if ind["evidence"] else "")
            rows.append([sev_badge(ind["severity"]), P(ind["title"]),
                         [P(ind["detail"])] + ([PM(truncate(ind["evidence"], 200))] if ind["evidence"] else []),
                         P(str(ind["points"]))])
        story.append(table(rows, [20 * mm, 52 * mm, 90 * mm, 12 * mm]))
    else:
        story.append(P("Không có chỉ báo nào.", small))

    # --- file & hash
    story.append(P("Thông tin file và mã băm", h2))
    f = result["file"]
    rows = [[P("Tên file", small), P(f["name"])], [P("Đường dẫn", small), PM(f["path"])],
            [P("Kích thước", small), P(f"{f['size_human']} ({f['size']} byte)")],
            [P("Loại nhận diện", small), P(f"{f['detected_type']}" + ("" if f["valid_pdf"] else " (không phải PDF hợp lệ)"))]]
    for k, v in (result.get("hashes") or {}).items():
        rows.append([P(k, small), PM(v)])
    story.append(table(rows, [34 * mm, 140 * mm], header=False))

    # --- VirusTotal
    vt = (result.get("virustotal") or {}).get("file")
    story.append(P("VirusTotal", h2))
    if vt and vt["status"] == "ok":
        story.append(P(f"{vt['malicious']} độc hại - {vt['suspicious']} nghi ngờ - {vt['harmless']} vô hại - "
                       f"{vt['undetected']} không phát hiện (tổng {vt['total']} engine)"
                       + (" - từ cache" if vt.get("cached") else "")))
        if vt.get("threat_label"):
            story.append(P("Nhãn mối đe doạ: " + vt["threat_label"], small))
    else:
        story.append(P((vt or {}).get("message") or "Không tra cứu VirusTotal trong lần quét này.", small))

    # --- cấu trúc
    st = result.get("structure")
    if st:
        story.append(P("Cấu trúc và từ khoá nguy hiểm", h2))
        present = [k for k in st["keywords"] if k["count"]]
        if present:
            rows = [[P("Keyword", small), P("Mức độ", small), P("Raw", small), P("Parsed", small), P("Mô tả", small)]]
            for k in present:
                rows.append([PM(k["name"]), sev_badge(k["severity"]), P(str(k["raw_count"])),
                             P(str(k["parsed_count"])), P(k["description"], small)])
            story.append(table(rows, [26 * mm, 20 * mm, 11 * mm, 13 * mm, 104 * mm]))
        else:
            story.append(P("Không có keyword nhạy cảm.", small))
        s = st["streams"]
        story.append(Spacer(1, 4))
        story.append(P(f"Stream: {s['total']} - entropy cao nhất {s['max_entropy']} bit/byte - "
                       f"stream đáng ngờ: {s['suspicious_count']} (ngưỡng {s['threshold']}).", small))
        susp = [x for x in s["top"] if x["suspicious"]][:8]
        if susp:
            rows = [[P("XRef", small), P("Loại", small), P("Entropy", small), P("Filter", small), P("Lý do", small)]]
            for x in susp:
                rows.append([P(str(x["xref"])), P(x["type"]), P(str(x["entropy_decoded"])),
                             PM(",".join(x["filters"]) or "-"), P(" ".join(x["reasons"]), small)])
            story.append(table(rows, [14 * mm, 22 * mm, 16 * mm, 32 * mm, 90 * mm]))

    # --- YARA
    ym = (result.get("yara") or {}).get("matches", [])
    if ym:
        story.append(P("Luật YARA khớp", h2))
        rows = [[P("Luật", small), P("Mức độ", small), P("Mô tả", small)]]
        for m in ym:
            rows.append([PM(m["rule"]), sev_badge(m["severity"]), P(m["description"], small)])
        story.append(table(rows, [52 * mm, 20 * mm, 102 * mm]))

    # --- JavaScript
    js = result.get("javascript")
    if js and js["has_javascript"]:
        story.append(P(f"JavaScript ({js['javascript_count']} đoạn)", h2))
        for s in js["javascript_sources"][:4]:
            head = (f"#{s['id']} - {s['source']} - {s['location']} - kích hoạt: {s['trigger']}"
                    + (" (tự chạy)" if s["auto_execute"] else ""))
            blocks = [P(head), Spacer(1, 3), P("Mã gốc", small), code_block(s["full_content"], 18)]
            if s["deobfuscation"]["changed"]:
                techs = ", ".join(s["deobfuscation"]["techniques"].keys())
                blocks += [Spacer(1, 3), P("Sau giải mã - " + techs, small), code_block(s["deobfuscated"], 18)]
            story.append(KeepTogether(blocks[:4]))
            story += blocks[4:]
            story.append(Spacer(1, 6))

    # --- links
    lk = result.get("links")
    story.append(P("Liên kết", h2))
    if lk and lk["links"]:
        rows = [[P("URL" + (" (đã defang)" if defang else ""), small), P("Mức độ", small), P("Cờ cảnh báo", small)]]
        for l in lk["links"][:50]:
            rows.append([PM(truncate(l["defanged"] if defang else l["url"], 120)), sev_badge(l["risk"]),
                         P("; ".join(l["flags"]) or "-", small)])
        story.append(table(rows, [80 * mm, 20 * mm, 74 * mm]))
    else:
        story.append(P("Không có liên kết.", small))

    # --- file nhúng
    emb = result.get("embedded")
    story.append(P("Tệp nhúng", h2))
    if emb and emb["files"]:
        rows = [[P("Tên tệp", small), P("Loại thật", small), P("Mức độ", small), P("SHA-256", small)]]
        for e in emb["files"]:
            rows.append([[P(e["filename"]), P(" ".join(e["reasons"]), small)], P(e["detected_type"], small),
                         sev_badge(e["risk"]), PM(e["sha256"])])
        story.append(table(rows, [46 * mm, 30 * mm, 20 * mm, 78 * mm]))
    else:
        story.append(P("Không có tệp đính kèm.", small))

    # --- metadata & forensics
    md = result.get("metadata")
    if md:
        story.append(P("Metadata và pháp y số", h2))
        rows = [[P(k, small), P(str(v))] for k, v in md["document_info"].items()]
        rows += [[P("Phiên bản PDF", small), P(md["structural_info"]["pdf_version"])],
                 [P("Số trang", small), P(str(md["structural_info"]["page_count"]))],
                 [P("Cập nhật tăng dần", small), P(str(md["edit_history"]["incremental_updates"]))]]
        story.append(table(rows, [40 * mm, 134 * mm], header=False))
        for a in md["anomalies"]:
            story.append(P(f"[{SEV_LABEL.get(a['severity'], a['severity'])}] {a['title']}: {a['detail']}", small))
    fo = result.get("forensics")
    if fo:
        story.append(Spacer(1, 6))
        ok = "Khớp" if fo["hash_unchanged"] else ("Không khớp" if fo["hash_unchanged"] is False else "Không kiểm tra")
        rows = [[P("Phương pháp bảo toàn", small), P(fo["method"])],
                [P("Khôi phục mtime/atime", small), P("Có" if fo["mtime_unchanged"] and fo["atime_restored"] else "Không")],
                [P("SHA-256 trước = sau", small), P(ok)], [P("Ghi chú", small), P(fo["ctime_note"], small)]]
        story.append(table(rows, [40 * mm, 134 * mm], header=False))

    story += [Spacer(1, 10), P("Báo cáo sinh tự động từ phân tích tĩnh; điểm rủi ro hỗ trợ ra quyết định và "
                               "không thay thế phân tích động trong sandbox. URL trong danh sách liên kết và chỉ báo đã được defang; mã JavaScript hiển thị nguyên văn dưới dạng văn bản.", small)]

    def decorate(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(C["bg"])
        canvas.rect(0, 0, A4[0], A4[1], stroke=0, fill=1)
        canvas.setFillColor(C["accent"])
        canvas.rect(0, A4[1] - 5 * mm, A4[0], 5 * mm, stroke=0, fill=1)
        canvas.setFont(fonts["sans"], 7.5)
        canvas.setFillColor(C["muted"])
        canvas.drawString(18 * mm, 10 * mm, f"PDFChecker {__version__}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Trang {doc.page}")
        canvas.restoreState()

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm, title=T("Báo cáo PDFChecker - " + result["file"]["name"]),
                            author="PDFChecker")
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return str(out)


# ---------------------------------------------------------------- điểm vào chung
def generate_report(result: dict, fmt: str = "pdf", out_path: Optional[str] = None, defang: bool = True,
                    operator: Optional[str] = None, out_dir: Optional[str] = None) -> dict:
    """Sinh báo cáo và trả về ``{"path", "format", "sha256"}`` (SHA-256 của chính báo cáo)."""
    fmt = fmt.lower()
    if fmt not in FORMATS:
        raise ValueError(f"Định dạng không hỗ trợ: {fmt} (chọn: {', '.join(FORMATS)})")
    result = _with_operator(result, operator)
    path = Path(out_path) if out_path else default_report_path(result, fmt, out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pdf":
        render_pdf(result, str(path), defang=defang)
    elif fmt == "html":
        path.write_text(render_html(result, defang=defang), encoding="utf-8")
    else:
        path.write_text(render_json(result), encoding="utf-8")
    return {"path": str(path), "format": fmt, "sha256": calculate_file_hashes(str(path))["SHA-256"]}
