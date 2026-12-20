"""Risk Scoring Engine: tổng hợp mọi module thành điểm 0-100 + kết luận + danh sách IoC.

Mô hình: mỗi chỉ báo (``Indicator``) mang số điểm; điểm của từng nhóm bị chặn trên (``CAPS``)
để một nhóm không thể áp đảo; tổng các nhóm bị chặn ở 100. Ngoài ra có các *luật ghi đè*
(VirusTotal đồng thuận, file thực thi + tự động chạy) vì tổ hợp tín hiệu mạnh hơn tổng điểm.

Ngưỡng: < 25 SAFE, 25-59 SUSPICIOUS, >= 60 MALICIOUS.
"""
from __future__ import annotations

from typing import Dict, List

from .link_extractor import defang_url
from .models import (Indicator, SEVERITY_RANK, VERDICT_LABEL_VI, VERDICT_MALICIOUS,
                     VERDICT_SAFE, VERDICT_SUSPICIOUS)

CAPS: Dict[str, int] = {
    "virustotal": 45, "javascript": 40, "structure": 30, "entropy": 12,
    "embedded": 40, "yara": 30, "links": 25, "metadata": 10, "file": 40,
}
CATEGORY_LABEL = {
    "virustotal": "VirusTotal", "javascript": "JavaScript", "structure": "Cấu trúc & keyword",
    "entropy": "Entropy / stream", "embedded": "File nhúng", "yara": "YARA",
    "links": "Liên kết", "metadata": "Metadata", "file": "Định dạng file",
}
THRESHOLD_MALICIOUS = 60
THRESHOLD_SUSPICIOUS = 25

# điểm cho từng keyword cấu trúc (đứng riêng; tổ hợp được cộng thêm bên dưới)
_KEYWORD_POINTS = {
    "/Launch": (15, "high"), "/RichMedia": (8, "high"), "/OpenAction": (5, "medium"),
    "/AA": (4, "medium"), "/JavaScript": (4, "medium"), "/JS": (2, "medium"),
    "/XFA": (4, "medium"), "/JBIG2Decode": (5, "medium"), "/SubmitForm": (5, "medium"),
    "/GoToR": (5, "medium"), "/ImportData": (4, "medium"), "/ObjStm": (1, "low"),
    "/AcroForm": (1, "low"), "/EmbeddedFile": (2, "medium"),
}


def _ind(items: List[Indicator], id_: str, cat: str, sev: str, title: str, pts: int,
         detail: str = "", evidence: str = "") -> None:
    items.append(Indicator(id=id_, category=cat, severity=sev, title=title, detail=detail,
                           evidence=evidence, points=pts))


def _score_virustotal(r: dict, out: List[Indicator]) -> None:
    vt = (r.get("virustotal") or {}).get("file")
    if not vt or vt.get("status") != "ok":
        return
    mal, sus, total = vt["malicious"], vt["suspicious"], vt["total"]
    ev = f"{mal} độc hại / {sus} nghi ngờ trên {total} engine"
    if mal >= 15:
        _ind(out, "VT_FILE_MALICIOUS_HIGH", "virustotal", "high", "VirusTotal: đa số engine báo độc hại", 45,
             "Hash của file bị rất nhiều engine phát hiện.", ev)
    elif mal >= 5:
        _ind(out, "VT_FILE_MALICIOUS", "virustotal", "high", "VirusTotal: nhiều engine báo độc hại", 36, "", ev)
    elif mal >= 1:
        _ind(out, "VT_FILE_FEW", "virustotal", "medium", "VirusTotal: một vài engine báo độc hại", 20,
             "Có thể là false positive; đối chiếu thêm các chỉ báo khác.", ev)
    if sus >= 1:
        _ind(out, "VT_FILE_SUSPICIOUS", "virustotal", "low", "VirusTotal: có engine báo nghi ngờ", min(8, 2 * sus), "", ev)
    if vt.get("threat_label"):
        _ind(out, "VT_THREAT_LABEL", "virustotal", "info", f"Nhãn mối đe doạ: {vt['threat_label']}", 0)


def _score_js(r: dict, out: List[Indicator]) -> None:
    js = r.get("javascript") or {}
    if not js.get("has_javascript"):
        return
    _ind(out, "JS_PRESENT", "javascript", "medium", "PDF chứa JavaScript", 10,
         f"{js['javascript_count']} đoạn mã được tìm thấy.")
    if js.get("auto_execute"):
        trig = sorted({s["trigger"] for s in js["javascript_sources"] if s["auto_execute"]})
        _ind(out, "JS_AUTOEXEC", "javascript", "high", "JavaScript tự chạy khi mở tài liệu", 10,
             "Cơ chế kích hoạt: " + ", ".join(trig))
    if js.get("obfuscated"):
        techs = sorted({t for s in js["javascript_sources"] for t in s["deobfuscation"]["techniques"]})
        layers = max(s["deobfuscation"]["layers"] for s in js["javascript_sources"])
        _ind(out, "JS_OBFUSCATED", "javascript", "high", "JavaScript bị làm rối (đã giải mã được)", 10,
             f"{layers} lớp giải mã.", "; ".join(techs[:6]))
    apis = js.get("known_exploit_apis") or []
    if apis:
        cves = sorted({a["cve"] for s in js["javascript_sources"] for a in s["dangerous_apis"] if a.get("cve")})
        _ind(out, "JS_EXPLOIT_API", "javascript", "high", "Gọi API khai thác đã biết", 22,
             "Các API gắn với lỗ hổng được công bố.", ", ".join(apis[:5]) + (f" ({', '.join(cves)})" if cves else ""))
    if js.get("heap_spray"):
        _ind(out, "JS_HEAP_SPRAY", "javascript", "high", "Dấu hiệu heap spray / NOP sled", 15)
    if any(s["deobfuscation"]["shellcode_like"] for s in js["javascript_sources"]):
        _ind(out, "JS_SHELLCODE_LIKE", "javascript", "high", "Chuỗi giải mã giống shellcode", 12,
             "unescape() sinh ra dữ liệu nhị phân.")
    medium_apis = sorted({a["api"] for s in js["javascript_sources"] for a in s["dangerous_apis"]
                          if a["severity"] != "high"})
    if medium_apis:
        _ind(out, "JS_RISKY_API", "javascript", "medium", "Gọi API Acrobat nhạy cảm", 5, "", ", ".join(medium_apis[:6]))
    urls = sorted({u for s in js["javascript_sources"] for u in s["iocs"]["urls"]})
    if urls:
        _ind(out, "JS_URL_IOC", "javascript", "medium", "JavaScript chứa URL/địa chỉ ngoài", 4, "", ", ".join(defang_url(u) for u in urls[:3]))


def _score_structure(r: dict, out: List[Indicator]) -> None:
    st = r.get("structure") or {}
    counts = {k["name"]: k["count"] for k in st.get("keywords", [])}
    for name, (pts, sev) in _KEYWORD_POINTS.items():
        c = counts.get(name, 0)
        if c:
            desc = next((k["description"] for k in st["keywords"] if k["name"] == name), "")
            _ind(out, f"KW_{name.strip('/').upper()}", "structure", sev,
                 f"Keyword {name} xuất hiện {c} lần", pts, desc, f"{name} ×{c}")
    if counts.get("/OpenAction") and (counts.get("/JavaScript") or counts.get("/JS")):
        _ind(out, "KW_OPENACTION_JS", "structure", "high", "Tổ hợp /OpenAction + JavaScript", 10,
             "Mẫu tấn công kinh điển: chạy script ngay khi mở file.")
    if counts.get("/Launch") and (counts.get("/OpenAction") or counts.get("/AA")):
        _ind(out, "KW_LAUNCH_AUTO", "structure", "high", "Tổ hợp /Launch + hành động tự động", 8)
    hidden = [k["name"] for k in st.get("keywords", []) if k.get("hidden_in_objstm")]
    if hidden:
        _ind(out, "KW_HIDDEN_OBJSTM", "structure", "medium", "Keyword nguy hiểm giấu trong object stream", 6,
             "Chỉ thấy sau khi giải nén ObjStm.", ", ".join(hidden))
    obf = st.get("obfuscated_names") or []
    if obf:
        _ind(out, "NAME_OBFUSCATION", "structure", "high", "Tên PDF bị mã hoá #xx để né bộ lọc", 12,
             "Kỹ thuật che keyword như /J#61vaScript.", ", ".join(f"{o['written']}→{o['decoded']}" for o in obf[:4]))
    if st.get("colors_over_2_24"):
        _ind(out, "KW_COLORS_OVERFLOW", "structure", "high", "/Colors > 2^24 (dấu hiệu khai thác tràn số)", 10,
             "Liên quan CVE-2013-2729.")
    for a in st.get("anomalies", []):
        pts = {"high": 6, "medium": 4, "low": 1}.get(a["severity"], 0)
        _ind(out, a["id"], "structure", a["severity"], a["title"], pts, a["detail"])


def _score_entropy(r: dict, out: List[Indicator]) -> None:
    s = (r.get("structure") or {}).get("streams") or {}
    hi = s.get("high_entropy_count", 0)
    if hi:
        top = [f"xref {x['xref']} ({x['entropy_decoded']})" for x in s.get("top", []) if x["suspicious"]][:4]
        _ind(out, "ENTROPY_HIGH", "entropy", "medium" if hi < 3 else "high",
             f"{hi} stream có entropy cao bất thường", 4 if hi < 3 else 8,
             f"Ngưỡng {s.get('threshold')} bit/byte sau giải nén.", ", ".join(top))
    if s.get("multi_filter_count"):
        _ind(out, "FILTER_CHAIN", "entropy", "medium", "Stream dùng chuỗi filter nhiều lớp", 4,
             f"{s['multi_filter_count']} stream.")


def _score_embedded(r: dict, out: List[Indicator]) -> None:
    emb = r.get("embedded") or {}
    if not emb.get("count"):
        return
    _ind(out, "EMB_PRESENT", "embedded", "low", f"PDF nhúng {emb['count']} tệp đính kèm", 3)
    for f in emb["files"]:
        if f["risk"] == "high":
            pts = 30 if (f["is_executable"] or f["is_script"]) else 20
            _ind(out, "EMB_DANGEROUS", "embedded", "high", f"File nhúng nguy hiểm: {f['filename']}", pts,
                 " ".join(f["reasons"][:3]), f"SHA-256 {f['sha256']}")
        elif f["risk"] == "medium":
            _ind(out, "EMB_SUSPICIOUS", "embedded", "medium", f"File nhúng đáng ngờ: {f['filename']}", 8,
                 " ".join(f["reasons"][:2]), f"SHA-256 {f['sha256']}")
        vt = f.get("vt")
        if vt and vt.get("status") == "ok" and vt["malicious"] >= 1:
            _ind(out, "EMB_VT", "embedded", "high", f"VirusTotal báo độc hại cho file nhúng {f['filename']}", 35,
                 "", f"{vt['malicious']}/{vt['total']} engine")


def _score_yara(r: dict, out: List[Indicator]) -> None:
    for m in (r.get("yara") or {}).get("matches", []):
        pts = {"high": 15, "medium": 8, "low": 3}.get(m["severity"], 3)
        _ind(out, f"YARA_{m['rule']}", "yara", m["severity"], f"YARA: {m['rule']}", pts,
             m.get("description", ""), "Quét trên: " + ", ".join(m.get("scanned", [])))


def _score_links(r: dict, out: List[Indicator]) -> None:
    links = (r.get("links") or {}).get("links", [])
    vt_bad = [l for l in links if l.get("vt") and l["vt"].get("status") == "ok" and l["vt"]["malicious"] >= 1]
    if vt_bad:
        _ind(out, "LINK_VT_MALICIOUS", "links", "high", f"{len(vt_bad)} URL bị VirusTotal báo độc hại", 12,
             "", ", ".join(l["defanged"] for l in vt_bad[:3]))
    high = [l for l in links if l["risk"] == "high" and l not in vt_bad]
    if high:
        _ind(out, "LINK_HIGH_RISK", "links", "high", f"{len(high)} URL có dấu hiệu nguy hiểm",
             20 if any("thực thi" in " ".join(l["flags"]) for l in high) else 12,
             "; ".join(high[0]["flags"][:2]), ", ".join(l["defanged"] for l in high[:3]))
    med = [l for l in links if l["risk"] == "medium"]
    if med:
        _ind(out, "LINK_SUSPICIOUS", "links", "medium", f"{len(med)} URL đáng ngờ (rút gọn/IP/punycode...)", 6,
             "", ", ".join(l["defanged"] for l in med[:3]))


def _score_metadata(r: dict, out: List[Indicator]) -> None:
    for a in (r.get("metadata") or {}).get("anomalies", []):
        pts = {"high": 5, "medium": 3, "low": 1}.get(a["severity"], 0)
        _ind(out, a["id"], "metadata", a["severity"], a["title"], pts, a["detail"])


def _score_file(r: dict, out: List[Indicator]) -> None:
    f = r.get("file") or {}
    if f.get("analysis_failed"):
        err = r.get("errors") or ["Không rõ nguyên nhân"]
        _ind(out, "ANALYSIS_INCOMPLETE", "file", "medium", "Phân tích không hoàn tất: không thể kết luận an toàn", 25,
             " ".join(err[:2]))
        return
    if f.get("valid_pdf") is False:
        if f.get("executable_disguised"):
            _ind(out, "FILE_DISGUISED_EXEC", "file", "high", "File đội lốt PDF nhưng là mã thực thi", 40,
                 f"Nội dung thật: {f.get('detected_type')}.")
        else:
            _ind(out, "FILE_NOT_PDF", "file", "medium", "Không phải PDF hợp lệ", 12, f.get("invalid_reason") or "")


_SCORERS = (_score_file, _score_virustotal, _score_js, _score_structure, _score_entropy,
            _score_embedded, _score_yara, _score_links, _score_metadata)


def score(result: dict) -> dict:
    """Tính điểm rủi ro cho kết quả phân tích ``result`` (dict từ analyzer)."""
    indicators: List[Indicator] = []
    for fn in _SCORERS:
        fn(result, indicators)

    by_cat: Dict[str, int] = {}
    for ind in indicators:
        by_cat[ind.category] = by_cat.get(ind.category, 0) + ind.points
    capped = {c: min(v, CAPS.get(c, 20)) for c, v in by_cat.items()}
    total = min(100, sum(capped.values()))

    overrides: List[str] = []
    ids = {i.id for i in indicators}
    vt = (result.get("virustotal") or {}).get("file") or {}
    if vt.get("status") == "ok" and vt.get("malicious", 0) >= 5:
        total = max(total, 85)
        overrides.append("VirusTotal đồng thuận (≥ 5 engine báo độc hại): nâng lên mức nguy hiểm.")
    emb = result.get("embedded") or {}
    structure_kw = {k["name"]: k["count"] for k in (result.get("structure") or {}).get("keywords", [])}
    if emb.get("has_executable") and (structure_kw.get("/Launch") or structure_kw.get("/OpenAction")
                                      or (result.get("javascript") or {}).get("auto_execute")):
        total = max(total, 75)
        overrides.append("File thực thi nhúng kết hợp cơ chế tự chạy: nâng lên mức nguy hiểm.")
    if "JS_EXPLOIT_API" in ids and "JS_AUTOEXEC" in ids:
        total = max(total, 70)
        overrides.append("API khai thác đã biết kết hợp JavaScript tự chạy: nâng lên mức nguy hiểm.")
    if "FILE_DISGUISED_EXEC" in ids:
        total = max(total, 80)
        overrides.append("File thực thi đội lốt PDF.")

    total = int(round(total))
    if total >= THRESHOLD_MALICIOUS:
        verdict = VERDICT_MALICIOUS
    elif total >= THRESHOLD_SUSPICIOUS:
        verdict = VERDICT_SUSPICIOUS
    else:
        verdict = VERDICT_SAFE

    indicators.sort(key=lambda i: (-SEVERITY_RANK[i.severity], -i.points, i.id))
    scored = [i.to_dict() for i in indicators if i.points > 0 or i.severity != "info"]
    summary = _summary(verdict, scored, total)
    return {
        "score": total, "verdict": verdict, "verdict_vi": VERDICT_LABEL_VI[verdict],
        "thresholds": {"suspicious": THRESHOLD_SUSPICIOUS, "malicious": THRESHOLD_MALICIOUS},
        "indicators": scored,
        "breakdown": [{"category": c, "label": CATEGORY_LABEL.get(c, c), "points": v,
                       "cap": CAPS.get(c, 20), "contribution": capped[c]}
                      for c, v in sorted(by_cat.items(), key=lambda kv: -capped[kv[0]]) if v > 0],
        "overrides": overrides,
        "summary": summary,
        "high_count": sum(1 for i in scored if i["severity"] == "high"),
        "medium_count": sum(1 for i in scored if i["severity"] == "medium"),
        "low_count": sum(1 for i in scored if i["severity"] in ("low", "info")),
    }


def _summary(verdict: str, indicators: List[dict], total: int) -> str:
    if verdict == VERDICT_SAFE and not indicators:
        return "Không phát hiện chỉ báo nguy hiểm nào qua phân tích tĩnh."
    top = [i["title"] for i in indicators[:3]]
    lead = {VERDICT_SAFE: "Rủi ro thấp", VERDICT_SUSPICIOUS: "Có dấu hiệu đáng ngờ",
            VERDICT_MALICIOUS: "Nhiều dấu hiệu độc hại"}[verdict]
    return f"{lead} (điểm {total}/100). Chỉ báo nổi bật: " + "; ".join(top) + "." if top else f"{lead} (điểm {total}/100)."


def collect_iocs(result: dict) -> dict:
    """Gom IoC dạng phẳng, thuận tiện đưa vào SIEM/SOAR."""
    hashes = result.get("hashes") or {}
    js = result.get("javascript") or {}
    emb = (result.get("embedded") or {}).get("files", [])
    links = (result.get("links") or {}).get("links", [])
    urls = [l["url"] for l in links]
    for s in js.get("javascript_sources", []):
        urls.extend(s["iocs"]["urls"])
    ips = sorted({ip for s in js.get("javascript_sources", []) for ip in s["iocs"]["ips"]})
    cves = sorted({a["cve"] for s in js.get("javascript_sources", []) for a in s["dangerous_apis"] if a.get("cve")})
    return {
        "file_hashes": hashes,
        "embedded_hashes": [{"name": f["filename"], "sha256": f["sha256"], "md5": f["hashes"]["MD5"]} for f in emb],
        "urls": sorted(set(urls)),
        "urls_defanged": sorted({defang_url(u) for u in urls}),
        "domains": sorted({l["domain"] for l in links if l.get("domain")}),
        "ips": ips,
        "embedded_filenames": [f["filename"] for f in emb],
        "cves": cves,
        "yara_rules": [m["rule"] for m in (result.get("yara") or {}).get("matches", [])],
    }
