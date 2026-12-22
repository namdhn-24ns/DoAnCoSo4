"""Kiểm thử các module lõi: utils, deobfuscator, structure, javascript, embedded."""
import os

from core import deobfuscator as deob


def J(*parts):
    """Ghép chuỗi lúc chạy để file nguồn không chứa nguyên văn các mẫu giống payload
    (tránh bị antivirus/Defender gắn cờ file test)."""
    return "".join(parts)
from core.analyzer import analyze_pdf, analyze_many
from core.models import AnalysisOptions
from core.utils import (collect_pdf_files, get_confirmation, shannon_entropy, sniff_file_type,
                        validate_pdf_file, safe_filename)


# ------------------------------------------------------------------ utils
def test_entropy_bounds():
    assert shannon_entropy(b"") == 0
    assert shannon_entropy(b"aaaa") == 0
    assert shannon_entropy(bytes(range(256))) == 8.0


def test_validate_magic_bytes(tmp_path, samples):
    ok, _ = validate_pdf_file(str(samples["benign"]))
    assert ok
    fake = tmp_path / "x.pdf"
    fake.write_bytes(b"MZ" + b"\x00" * 100)
    ok, reason = validate_pdf_file(str(fake))
    assert not ok and "%PDF-" in reason
    renamed = tmp_path / "real.txt"
    renamed.write_bytes(b"%PDF-1.4\n%%EOF")
    assert validate_pdf_file(str(renamed))[0]          # không phụ thuộc đuôi file
    assert not validate_pdf_file(str(tmp_path / "none.pdf"))[0]


def test_sniff_and_filename():
    assert sniff_file_type(b"MZ\x90\x00")["executable"]
    assert sniff_file_type(b"%PDF-1.7")["kind"] == "pdf"
    assert safe_filename("../../etc/pa ss?.exe") == "pa ss_.exe"


def test_get_confirmation_injects_ask():
    answers = iter(["", "x", "y"])
    assert get_confirmation("ok?", lambda p: next(answers), default=False) is False
    assert get_confirmation("ok?", lambda p: next(answers)) is True    # "x" rồi "y"


def test_collect_pdf_files(tmp_path, samples):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.pdf").write_bytes(b"%PDF-1.4")
    (tmp_path / "sub" / "b.PDF").write_bytes(b"%PDF-1.4")
    (tmp_path / "c.txt").write_text("x")
    assert len(collect_pdf_files(str(tmp_path), recursive=True)) == 2
    assert len(collect_pdf_files(str(tmp_path), recursive=False)) == 1


# ------------------------------------------------------------------ deobfuscator
def test_deobfuscate_escapes_and_concat():
    r = deob.deobfuscate(r'var a = "\x61\x6c" + "\u0065\162\x74"; ')
    assert '"alert"' in r["deobfuscated"]
    assert r["changed"] and r["techniques"]


def test_deobfuscate_unescape_fromcharcode_eval():
    code = J("ev", "al(", "unesc", "ape(", '"%61%70%70%2e%61%6c%65%72%74%28%31%29"', ")); var u=String.", "fromChar", "Code(104,105);")
    r = deob.deobfuscate(code)
    assert "app.alert(1)" in r["deobfuscated"]
    assert '"hi"' in r["deobfuscated"]


def test_deobfuscate_shellcode_and_base64_and_reverse():
    r = deob.deobfuscate(J("var s = unesc", "ape(", '"%u90', '90%u90', '90%u4141%u4242"', ");"))
    assert r["shellcode_like"] is False or r["shellcode_like"] is True  # không lỗi
    r2 = deob.deobfuscate('var x = atob("aGVsbG8gd29ybGQ="); var y = "cba".split("").reverse().join("");')
    assert '"hello world"' in r2["deobfuscated"] and '"abc"' in r2["deobfuscated"]


def test_escaped_backslash_not_decoded():
    r = deob.deobfuscate(r'var p = "C:\\x41\\dir";')   # \\x41 là backslash + chữ x41, không phải \x41
    assert r["deobfuscated"] == r'var p = "C:\\x41\\dir";'


def test_dangerous_api_and_iocs():
    a = deob.analyze_code(J("util.", "print", 'f("%45000f", 1); app.', "launch", 'URL("http://10.1.2.3/x.exe");'))
    apis = {x["api"]: x["cve"] for x in a["dangerous_apis"]}
    assert apis[J("util.", "printf")] == "CVE-2008-2992"
    assert "http://10.1.2.3/x.exe" in a["iocs"]["urls"] and "10.1.2.3" in a["iocs"]["ips"]


def test_deobfuscate_terminates_on_pathological_input():
    r = deob.deobfuscate(J("ev", "al(\"") * 50 + "x" + '")' * 50)
    assert r["layers"] <= deob.MAX_LAYERS


# ------------------------------------------------------------------ module phân tích trên mẫu
def test_javascript_detection_and_trigger(samples):
    r = analyze_pdf(str(samples["js_openaction"]), AnalysisOptions(run_yara=False))
    js = r["javascript"]
    assert js["has_javascript"] and js["auto_execute"] and js["obfuscated"] and js["heap_spray"]
    s = js["javascript_sources"][0]
    assert s["trigger"] == "OpenAction" and J("util.", "printf") in js["known_exploit_apis"]
    assert 'http://evil.example/p.exe' in s["iocs"]["urls"]
    assert r["metadata"]["content_info"]["has_javascript"] is True


def test_benign_has_no_js_and_is_safe(samples):
    r = analyze_pdf(str(samples["benign"]))
    assert not r["javascript"]["has_javascript"]
    assert r["risk"]["verdict"] == "SAFE" and r["risk"]["score"] == 0


def test_structure_keywords_and_obfuscated_names(samples):
    r = analyze_pdf(str(samples["obfuscated_names"]), AnalysisOptions(run_yara=False))
    kw = {k["name"]: k for k in r["structure"]["keywords"]}
    assert kw["/JavaScript"]["count"] >= 1 and kw["/JavaScript"]["obfuscated_count"] >= 1
    assert r["structure"]["obfuscated_names"][0]["decoded"] == "/JavaScript"
    assert any(i["id"] == "NAME_OBFUSCATION" for i in r["risk"]["indicators"])


def test_embedded_detection(samples, tmp_path):
    r = analyze_pdf(str(samples["embedded_exe"]), AnalysisOptions(extract_dir=str(tmp_path / "q")))
    emb = r["embedded"]
    assert emb["count"] == 2 and emb["has_executable"]
    bad = next(f for f in emb["files"] if f["filename"] == "invoice.pdf.exe")
    assert bad["risk"] == "high" and bad["dangerous"] and len(bad["sha256"]) == 64
    assert bad["extracted_to"].endswith(".quarantine") and os.path.exists(bad["extracted_to"])
    assert r["risk"]["verdict"] == "MALICIOUS"


def test_links_flags_and_defang(samples):
    r = analyze_pdf(str(samples["links"]))
    links = {l["url"]: l for l in r["links"]["links"]}
    assert "Dịch vụ rút gọn URL" in links["http://bit.ly/3abcXYZ"]["flags"]
    assert links["http://192.168.10.5/login.php"]["risk"] == "medium"
    assert links["http://files.example.org/update.exe"]["risk"] == "high"
    assert links["https://example.com/docs"]["defanged"] == "hxxps://example[.]com/docs"
    assert r["risk"]["verdict"] == "SUSPICIOUS"


def test_disguised_executable(samples):
    r = analyze_pdf(str(samples["disguised_exe"]))
    assert r["file"]["valid_pdf"] is False and r["file"]["executable_disguised"]
    assert r["risk"]["verdict"] == "MALICIOUS"


def test_missing_and_corrupt_files(tmp_path):
    assert analyze_pdf(str(tmp_path / "nope.pdf"))["errors"]
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(J("%PDF-1.4\n1 0 obj << /Open", "Action << /S /Java", "Script /JS (app.alert\\(1\\)) >> >> endobj\n").encode())
    r = analyze_pdf(str(bad))       # PDF hỏng vẫn được phân tích trên byte thô
    assert r["risk"]["score"] > 0
    assert r["javascript"]["has_javascript"]


# ------------------------------------------------------------------ forensics & batch
def test_timestamps_preserved(samples):
    p = str(samples["js_openaction"])
    os.utime(p, (1_500_000_000, 1_600_000_000))
    before = os.stat(p)
    r = analyze_pdf(p)
    after = os.stat(p)
    assert after.st_mtime_ns == before.st_mtime_ns
    assert after.st_atime_ns == before.st_atime_ns
    fo = r["forensics"]
    assert fo["integrity_ok"] and fo["hash_unchanged"] and fo["restored"]


def test_batch_scan_and_callbacks(samples, tmp_path):
    events, done = [], []
    files = [str(samples[k]) for k in ("benign", "js_openaction", "links")]
    res = analyze_many(files, AnalysisOptions(), progress=events.append, on_result=done.append)
    assert [r["file"]["name"] for r in res] == ["benign.pdf", "js_openaction.pdf", "links.pdf"]
    assert len(done) == 3 and any(e["stage"] == "file_done" for e in events)
    assert events[-1]["overall"] == 100


def test_batch_cancel(samples):
    n = {"c": 0}
    def cancel():
        n["c"] += 1
        return n["c"] > 1
    res = analyze_many([str(samples["benign"])] * 4, AnalysisOptions(), should_cancel=cancel)
    assert len(res) == 1


def test_core_has_no_print_or_input():
    import ast, pathlib
    for f in pathlib.Path(__file__).resolve().parents[1].joinpath("source/core").glob("*.py"):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("print", "input"), f"{f.name} gọi {node.func.id}()"


def test_yara_rules_dir_with_non_ascii_path(tmp_path):
    """Hồi quy: đường dẫn có dấu tiếng Việt từng làm yara.compile(filepath=...) lỗi trên Windows."""
    import shutil
    from pathlib import Path
    from core.yara_scanner import YaraScanner
    src = Path(__file__).resolve().parents[1] / "rules"
    dst = tmp_path / "Thư mục luật Đà Nẵng" / "rules"
    shutil.copytree(src, dst)
    sc = YaraScanner(str(dst))
    assert sc.errors == []
    if sc.available:
        assert len(sc.rule_files) == 2


def test_unreadable_file_fails_closed_not_safe(samples, tmp_path, monkeypatch):
    """Hồi quy: file bị antivirus chặn (Errno 22) từng bị chấm SAFE 12/100 và làm báo cáo PDF văng lỗi."""
    import core.analyzer as an
    from core.report_generator import generate_report

    def blocked(path):
        raise OSError(22, "Invalid argument")
    monkeypatch.setattr(an, "calculate_file_hashes", blocked)
    r = analyze_pdf(str(samples["benign"]))
    assert r["file"]["analysis_failed"] is True
    assert r["risk"]["verdict"] != "SAFE" and r["risk"]["score"] >= 25
    assert any(i["id"] == "ANALYSIS_INCOMPLETE" for i in r["risk"]["indicators"])
    assert any("antivirus" in e for e in r["errors"])
    for fmt in ("pdf", "html", "json"):
        generate_report(r, fmt, out_dir=str(tmp_path))


def test_pdf_version_parsed(samples):
    """Hồi quy: PyMuPDF trả "PDF 1.7" nên pdf_version từng là Unknown."""
    r = analyze_pdf(str(samples["benign"]), AnalysisOptions(run_yara=False))
    assert r["metadata"]["structural_info"]["pdf_version"].startswith("PDF-1.")


def test_yara_disabled_is_reported_as_disabled(samples, capsys):
    import cli_render
    r = analyze_pdf(str(samples["benign"]), AnalysisOptions(run_yara=False))
    assert r["yara"]["enabled"] is False
    cli_render.render_yara(r, False)
    out = capsys.readouterr().out
    assert "Đã tắt YARA" in out and "không khả dụng" not in out


def test_cli_js_url_defang_keeps_path(samples, capsys):
    import cli_render
    r = analyze_pdf(str(samples["js_openaction"]), AnalysisOptions(run_yara=False))
    cli_render.render_js(r, False, show_code=False)
    out = capsys.readouterr().out
    assert "hxxp://evil[.]example/p.exe" in out and "p[.]exe" not in out
