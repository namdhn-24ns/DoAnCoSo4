"""Hiển thị kết quả phân tích trên terminal (nằm ngoài core nên được phép print)."""
from __future__ import annotations

import os
import sys

from core.link_extractor import defang_url

_COLORS = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "orange": "38;5;173",
           "gray": "90", "bold": "1"}
SEV_COLOR = {"high": "red", "medium": "yellow", "low": "green", "info": "gray"}
SEV_VI = {"high": "CAO", "medium": "TRUNG BÌNH", "low": "THẤP", "info": "INFO"}
VERDICT_COLOR = {"SAFE": "green", "SUSPICIOUS": "yellow", "MALICIOUS": "red"}


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    return stream.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, color: str, enabled: bool = True) -> str:
    if not enabled or color not in _COLORS:
        return str(text)
    return f"\033[{_COLORS[color]}m{text}\033[0m"


def hr(title: str, color: bool) -> None:
    print("\n" + c(f"=== {title} ===", "orange", color))


def render_summary(r: dict, color: bool) -> None:
    risk = r["risk"]
    vc = VERDICT_COLOR[risk["verdict"]]
    f = r["file"]
    print(c(f"\n{f['name']}", "bold", color) + c(f"  ({f['size_human']}, {f['detected_type']})", "gray", color))
    bar_len = 30
    filled = round(risk["score"] / 100 * bar_len)
    bar = "█" * filled + "░" * (bar_len - filled)
    print(f"Điểm rủi ro: {c(str(risk['score']) + '/100', vc, color)}  {c(bar, vc, color)}  "
          f"{c(risk['verdict'] + ' - ' + risk['verdict_vi'], vc, color)}")
    print(risk["summary"])
    for o in risk["overrides"]:
        print(c("  ! " + o, "red", color))
    for e in r["errors"]:
        print(c("  Lỗi: " + e, "red", color))
    for w in r["warnings"]:
        print(c("  Cảnh báo: " + w, "yellow", color))
    if risk["indicators"]:
        hr("Chỉ báo rủi ro (IoCs)", color)
        for i in risk["indicators"]:
            tag = c(f"[{SEV_VI[i['severity']]:<10}]", SEV_COLOR[i["severity"]], color)
            pts = c(f"+{i['points']}", "gray", color) if i["points"] else ""
            print(f" {tag} {i['title']} {pts}")
            if i["detail"]:
                print(f"              {i['detail']}")
            if i["evidence"]:
                print(c(f"              {i['evidence']}", "gray", color))


def render_hashes(r: dict, color: bool) -> None:
    hr("Mã băm", color)
    for k, v in (r.get("hashes") or {}).items():
        print(f"{k:8s}: {v}")
    vt = (r.get("virustotal") or {}).get("file")
    if vt:
        render_vt(vt, color)


def render_vt(vt: dict, color: bool, indent: str = "") -> None:
    if vt["status"] == "ok":
        mal = c(str(vt["malicious"]), "red" if vt["malicious"] else "green", color)
        print(f"{indent}VirusTotal: {mal} độc hại, {vt['suspicious']} nghi ngờ, {vt['harmless']} vô hại, "
              f"{vt['undetected']} không phát hiện (tổng {vt['total']})" + (" [cache]" if vt.get("cached") else ""))
        if vt.get("threat_label"):
            print(f"{indent}  Nhãn: {vt['threat_label']}")
        if vt.get("permalink"):
            print(f"{indent}  {vt['permalink']}")
    else:
        print(f"{indent}VirusTotal: {vt['message'] or vt['status']}")


def render_structure(r: dict, color: bool) -> None:
    st = r.get("structure")
    if not st:
        return
    hr("Cấu trúc và từ khoá nguy hiểm", color)
    print(f"{'Keyword':<14}{'Mức độ':<12}{'Raw':>5}{'Parsed':>8}  Ghi chú")
    for k in st["keywords"]:
        if not k["count"]:
            continue
        note = []
        if k["hidden_in_objstm"]:
            note.append(f"giấu trong ObjStm (+{k['hidden_in_objstm']})")
        if k["obfuscated_count"]:
            note.append(f"tên bị mã hoá x{k['obfuscated_count']}")
        sev = k["severity"]
        label = c(SEV_VI[sev].ljust(12), SEV_COLOR[sev], color)
        print(f"{k['name']:<14}{label}{k['raw_count']:>5}{k['parsed_count']:>8}  {'; '.join(note)}")
    for a in st["anomalies"]:
        print(c(f" ! {a['title']}: {a['detail']}", "yellow", color))
    s = st["streams"]
    print(f"\nStream: {s['analyzed']}/{s['total']} - entropy cao nhất {s['max_entropy']} bit/byte - "
          f"đáng ngờ: {s['suspicious_count']} (ngưỡng {s['threshold']})")
    for x in [t for t in s["top"] if t["suspicious"]][:10]:
        print(f"  xref {x['xref']:<5} entropy {x['entropy_decoded']:<6} filters={','.join(x['filters']) or '-'}")
        for reason in x["reasons"]:
            print(c(f"      {reason}", "gray", color))


def render_yara(r: dict, color: bool) -> None:
    y = r.get("yara") or {}
    hr("Luật YARA", color)
    if y.get("enabled") is False:
        print("Đã tắt YARA trong lần quét này (--no-yara).")
        return
    if not y.get("available"):
        print("YARA không khả dụng: " + str((y.get("status") or {}).get("reason") or "không rõ lý do"))
        return
    if not y["matches"]:
        print("Không có luật nào khớp.")
    for m in y["matches"]:
        print(f" [{SEV_VI.get(m['severity'], m['severity'])}] {m['rule']} - {m['description']}")
        print(c(f"      khớp trên: {', '.join(m['scanned'])}", "gray", color))


def render_js(r: dict, color: bool, show_code: bool = True) -> None:
    js = r.get("javascript")
    hr("JavaScript", color)
    if not js or not js["has_javascript"]:
        print("Không phát hiện JavaScript.")
        return
    print(f"Tìm thấy {js['javascript_count']} đoạn; tự chạy khi mở: {'CÓ' if js['auto_execute'] else 'không'}")
    for s in js["javascript_sources"]:
        print(c(f"\n#{s['id']} {s['source']} - {s['location']} (kích hoạt: {s['trigger']})", "bold", color))
        d = s["deobfuscation"]
        if d["techniques"]:
            print("  Đã giải mã: " + ", ".join(f"{k} x{v}" for k, v in d["techniques"].items()))
        for a in s["dangerous_apis"]:
            print(c(f"  API đáng ngờ: {a['api']} {a['cve'] or ''} - {a['description']}", SEV_COLOR[a["severity"]], color))
        for u in s["iocs"]["urls"]:
            print(f"  URL: {defang_url(u)}")
        if show_code:
            print(c("  --- mã gốc ---", "gray", color))
            print(_indent(s["content"]))
            if d["changed"]:
                print(c("  --- sau giải mã ---", "gray", color))
                print(_indent(s["deobfuscated"][:1500]))
    for p in js["suspicious_patterns"]:
        print(f" [{p['severity']}] {p['type']}: {p['pattern']} ({p['location']})")


def _indent(text: str, pad: str = "    ") -> str:
    return "\n".join(pad + line for line in text.splitlines()[:25])


def render_links(r: dict, color: bool, defang: bool = True) -> None:
    lk = r.get("links")
    hr("Liên kết", color)
    if not lk or not lk["links"]:
        print("Không có liên kết.")
        return
    print(f"{lk['count']} liên kết duy nhất, {lk['flagged_count']} có cờ cảnh báo.")
    for i, l in enumerate(lk["links"], 1):
        shown = l["defanged"] if defang else l["url"]
        tag = c("[" + SEV_VI[l["risk"]] + "]", SEV_COLOR[l["risk"]], color)
        print(f"{i:>3}. {tag} {shown}")
        for fl in l["flags"]:
            print(c(f"       - {fl}", "gray", color))
        if l.get("vt"):
            render_vt(l["vt"], color, "       ")


def render_embedded(r: dict, color: bool) -> None:
    emb = r.get("embedded")
    hr("Tệp nhúng", color)
    if not emb or not emb["files"]:
        print("Không có tệp đính kèm.")
        return
    for f in emb["files"]:
        print(f"{c(f['filename'], 'bold', color)}  [{SEV_VI[f['risk']]}]  {f['detected_type']}, {f['size_human']}")
        print(f"   SHA-256: {f['sha256']}")
        for reason in f["reasons"]:
            print(c(f"   - {reason}", SEV_COLOR[f["risk"]], color))
        if f.get("vt"):
            render_vt(f["vt"], color, "   ")
        if f.get("extracted_to"):
            print(f"   Đã trích ra: {f['extracted_to']}")


def render_metadata(r: dict, color: bool) -> None:
    m = r.get("metadata")
    hr("Metadata", color)
    if not m:
        print("Không đọc được metadata.")
        return
    for section in ("file_system", "document_info", "structural_info", "page_info", "document_structure",
                    "content_info", "security_info", "additional_properties", "edit_history"):
        data = m.get(section)
        if data:
            print(c(f"\n-- {section.replace('_', ' ').title()} --", "gray", color))
            for k, v in data.items():
                print(f"{k}: {v}")
    for a in m["anomalies"]:
        print(c(f" ! [{SEV_VI[a['severity']]}] {a['title']}: {a['detail']}", SEV_COLOR[a["severity"]], color))


def render_forensics(r: dict, color: bool) -> None:
    fo = r.get("forensics")
    if not fo:
        return
    hr("Bảo toàn chứng cứ số", color)
    ok = lambda b: c("OK", "green", color) if b else c("THAY ĐỔI", "red", color)  # noqa: E731
    print(f"mtime không đổi : {ok(fo['mtime_unchanged'])}")
    print(f"atime khôi phục : {ok(fo['atime_restored'])}")
    print(f"kích thước      : {ok(fo['size_unchanged'])}")
    if fo["hash_checked"]:
        print(f"SHA-256 trước=sau: {ok(fo['hash_unchanged'])}")
    print(c(fo["ctime_note"], "gray", color))
