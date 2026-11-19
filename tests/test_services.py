"""Kiểm thử VirusTotal client + cache (mock HTTP), config, báo cáo, risk scoring."""
import json

import pytest

from core import config_manager as cm
from core.cache import VTCache
from core.history_db import HistoryDB
from core.report_generator import generate_report, render_html, render_json
from core.analyzer import analyze_pdf
from core.models import AnalysisOptions
from core.risk_scorer import score
from core.vt_client import VirusTotalClient, url_id

SHA = "a" * 64


class FakeResp:
    def __init__(self, status, payload=None):
        self.status_code, self._p = status, payload or {}
    def json(self):
        return self._p


class FakeSession:
    def __init__(self, routes):
        self.routes, self.calls = routes, []
    def request(self, method, url, **kw):
        self.calls.append((method, url))
        for (m, suffix), resp in self.routes.items():
            if m == method and url.endswith(suffix):
                return resp
        return FakeResp(404)


def vt_file_payload(mal=7, total=70):
    return {"data": {"attributes": {
        "last_analysis_stats": {"malicious": mal, "suspicious": 1, "harmless": 10, "undetected": total - mal - 11},
        "last_analysis_results": {"EngA": {"category": "malicious", "result": "Trojan.PDF"}},
        "popular_threat_classification": {"suggested_threat_label": "trojan.pdf/exploit"},
        "last_analysis_date": 1700000000, "type_description": "PDF"}}}


def test_vt_file_lookup_normalizes_and_caches(tmp_path):
    sess = FakeSession({("GET", f"/files/{SHA}"): FakeResp(200, vt_file_payload())})
    cache = VTCache(str(tmp_path / "c.db"))
    c = VirusTotalClient(api_key="k" * 64, cache=cache, session=sess)
    r1 = c.lookup_file(SHA)
    assert r1["status"] == "ok" and r1["malicious"] == 7 and r1["threat_label"] == "trojan.pdf/exploit" and not r1["cached"]
    r2 = c.lookup_file(SHA)                       # lần 2 lấy từ cache, không gọi mạng
    assert r2["cached"] and len(sess.calls) == 1 and c.cache_hits == 1
    assert cache.usage_today()["requests"] == 1 and cache.usage_today()["cache_hits"] == 1


def test_vt_not_found_is_cached_but_errors_are_not(tmp_path):
    sess = FakeSession({})
    cache = VTCache(str(tmp_path / "c.db"))
    c = VirusTotalClient(api_key="k" * 64, cache=cache, session=sess)
    assert c.lookup_file(SHA)["status"] == "not_found"
    c.lookup_file(SHA)
    assert len(sess.calls) == 1
    sess2 = FakeSession({("GET", f"/files/{'b' * 64}"): FakeResp(500)})
    c2 = VirusTotalClient(api_key="k" * 64, cache=cache, session=sess2)
    assert c2.lookup_file("b" * 64)["status"] == "error"
    c2.lookup_file("b" * 64)
    assert len(sess2.calls) == 2


def test_vt_disabled_limit_and_auth(tmp_path):
    assert VirusTotalClient(api_key=None).lookup_file(SHA)["status"] == "disabled"
    sess = FakeSession({("GET", f"/urls/{url_id('http://a.com')}"): FakeResp(401)})
    c = VirusTotalClient(api_key="k" * 64, api_limit=1, session=sess, use_cache=False)
    assert c.lookup_url("http://a.com")["status"] == "auth_error"
    assert c.lookup_url("http://b.com")["status"] == "limit_reached"
    assert c.lookup_file(SHA)["status"] != "limit_reached"   # hash file chính không bị giới hạn


def test_vt_url_submit_and_poll():
    uid = url_id("http://new.example")
    sess = FakeSession({("GET", f"/urls/{uid}"): FakeResp(404),
                        ("POST", "/urls"): FakeResp(200, {"data": {"id": "an-1"}}),
                        ("GET", "/analyses/an-1"): FakeResp(200, {"data": {"attributes": {
                            "status": "completed", "stats": {"malicious": 2, "harmless": 60}, "results": {}}}})})
    c = VirusTotalClient(api_key="k" * 64, session=sess, use_cache=False, poll_delay=0, sleep=lambda s: None)
    r = c.lookup_url("http://new.example")
    assert r["status"] == "ok" and r["malicious"] == 2 and r["permalink"].endswith(uid)
    assert c.lookups_made == 1 and c.requests_made == 3


def test_cache_ttl_expiry(tmp_path, monkeypatch):
    cache = VTCache(str(tmp_path / "c.db"), ttl_file_h=1)
    cache.set("file", SHA, {"status": "ok", "malicious": 1})
    assert cache.get("file", SHA)["malicious"] == 1
    import time
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 7200)
    assert cache.get("file", SHA) is None
    assert cache.stats()["entries"] == 0


def test_config_key_roundtrip_and_validation():
    assert not cm.set_api_key_secure("short")[0]
    key = "ab" * 32
    assert cm.set_api_key_secure(key)[0]
    assert cm.get_api_key() == (True, key) and cm.get_masked_api_key().startswith("abababab")
    assert cm.remove_api_key()[0] and cm.get_api_key()[0] is False


def test_env_key_fallback(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "cd" * 32)
    assert cm.get_api_key() == (True, "cd" * 32)


def test_settings_validation():
    assert cm.set_api_limit(25)[0] and cm.get_api_limit() == (True, 25)
    assert not cm.set_api_limit(0)[0] and not cm.set_api_limit(10 ** 6)[0]
    assert not cm.save_settings({"api_limit": "9"})[0]
    assert cm.save_settings({"cache_ttl_url_hours": 5})[0] and cm.load_settings()["cache_ttl_url_hours"] == 5


def test_history_roundtrip(samples):
    r = analyze_pdf(str(samples["js_openaction"]))
    db = HistoryDB()
    sid = db.add_scan(r)
    got = db.get_scan(sid)
    assert got["risk"]["score"] == r["risk"]["score"] and got["scan_id"] == sid
    assert db.list_scans(query="js_open")[0]["id"] == sid
    assert db.stats()["malicious"] == 1
    assert db.delete_scan(sid) and db.get_scan(sid) is None


def test_vt_malicious_forces_verdict(samples):
    r = analyze_pdf(str(samples["benign"]))
    r["virustotal"]["file"] = {"status": "ok", "malicious": 12, "suspicious": 0, "total": 70, "threat_label": None}
    k = score(r)
    assert k["verdict"] == "MALICIOUS" and k["score"] >= 85 and k["overrides"]


def test_report_formats(samples, tmp_path):
    r = analyze_pdf(str(samples["js_openaction"]))
    out = {}
    for fmt in ("pdf", "html", "json"):
        out[fmt] = generate_report(r, fmt, out_dir=str(tmp_path), operator="Nam")
        assert len(out[fmt]["sha256"]) == 64
    assert open(out["pdf"]["path"], "rb").read(5) == b"%PDF-"
    html = open(out["html"]["path"], encoding="utf-8").read()
    assert "MALICIOUS" in html and "hxxp://evil[.]example" in html and 'href="http' not in html
    ioc_block = html.split("Chỉ báo rủi ro")[1].split("Thông tin file")[0]
    assert "http://evil.example" not in ioc_block          # chỉ báo/IoC không còn URL nguyên bản
    data = json.load(open(out["json"]["path"], encoding="utf-8"))
    assert data["event"]["verdict"] == "MALICIOUS" and data["iocs"]["cves"] == ["CVE-2008-2992"]
    with pytest.raises(ValueError):
        generate_report(r, "docx")


def test_html_escapes_untrusted_content(samples):
    r = analyze_pdf(str(samples["benign"]))
    r["file"]["name"] = "<script>alert(1)</script>.pdf"
    assert "<script>alert(1)</script>" not in render_html(r)
