"""Kiểm thử Web API (TestClient) và CLI."""
import json
import os
import time

import pytest
from fastapi.testclient import TestClient

import main as cli
from web.app import create_app


@pytest.fixture
def client():
    return TestClient(create_app(), base_url="http://localhost:8000")


def wait_job(c, job_id):
    for _ in range(100):
        j = c.get(f"/api/jobs/{job_id}").json()
        if j["status"] in ("done", "error", "cancelled"):
            return j
        time.sleep(0.1)
    raise AssertionError("job không kết thúc")


def test_index_and_health(client):
    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/static/core.js").status_code == 200


def test_host_and_origin_guard(client):
    assert client.get("/", headers={"host": "evil.example"}).status_code == 403
    assert client.delete("/api/scans", headers={"origin": "http://evil.example"}).status_code == 403
    assert client.delete("/api/scans", headers={"origin": "null"}).status_code == 403
    assert client.delete("/api/scans", headers={"origin": "http://localhost:8000"}).status_code == 200


def test_upload_scan_history_report(client, samples):
    files = [("files", ("mal.pdf", open(samples["js_openaction"], "rb"), "application/pdf")),
             ("files", ("ok.pdf", open(samples["benign"], "rb"), "application/pdf"))]
    job = client.post("/api/scan", files=files, data={"last_modified": ["1600000000000", "1600000000000"]}).json()
    done = wait_job(client, job["id"])
    assert done["status"] == "done" and [r["verdict"] for r in done["results"]] == ["MALICIOUS", "SAFE"]
    sid = done["results"][0]["scan_id"]
    scan = client.get(f"/api/scans/{sid}").json()
    assert scan["file"]["path"] == "(tải lên) mal.pdf"                       # không lộ đường dẫn tạm
    assert scan["metadata"]["file_system"]["last_modified"].startswith("2020-09-13")   # mtime gốc từ trình duyệt
    assert len(client.get("/api/scans").json()["items"]) == 2
    for fmt, magic in (("pdf", b"%PDF-"), ("html", b"<!DOCTYPE"), ("json", b"{")):
        r = client.get(f"/api/scans/{sid}/report?fmt={fmt}")
        assert r.status_code == 200 and r.content.startswith(magic) and r.headers["x-report-sha256"]
    assert client.get(f"/api/scans/{sid}/report?fmt=exe").status_code == 400
    assert client.delete(f"/api/scans/{sid}").status_code == 200
    assert client.get(f"/api/scans/{sid}").status_code == 404
    st = client.get("/api/stats").json()
    assert st["history"]["total"] == 1


def test_scan_path_keeps_timestamps(client, samples):
    p = str(samples["links"])
    os.utime(p, (1_500_000_000, 1_600_000_000))
    before = os.stat(p).st_mtime_ns
    job = client.post("/api/scan-path", json={"path": os.path.dirname(p), "recursive": False}).json()
    assert wait_job(client, job["id"])["status"] == "done"
    assert os.stat(p).st_mtime_ns == before
    assert client.post("/api/scan-path", json={"path": "/khong/ton/tai"}).status_code == 404


def test_settings_api(client):
    s = client.get("/api/settings").json()
    import importlib.util
    assert s["backend_available"] and not s["api_key_set"]
    assert s["yara"]["available"] == (importlib.util.find_spec("yara") is not None)
    assert client.put("/api/settings/api-key", json={"api_key": "xyz"}).status_code == 400
    key = "ab" * 32
    r = client.put("/api/settings/api-key", json={"api_key": key}).json()
    assert r["api_key_set"] and "*" in r["api_key_masked"] and key not in json.dumps(r)
    assert client.put("/api/settings", json={"api_limit": 50}).json()["api_limit"] == 50
    assert client.put("/api/settings", json={"api_limit": 0}).status_code == 400
    assert client.delete("/api/settings/api-key").status_code == 200
    assert client.delete("/api/cache").status_code == 200


def test_oversize_upload_rejected(client, monkeypatch):
    import web.app as appmod
    monkeypatch.setattr(appmod, "MAX_UPLOAD_MB", 0)
    c = TestClient(appmod.create_app(), base_url="http://localhost:8000")
    job = c.post("/api/scan", files=[("files", ("big.pdf", b"%PDF-1.4" + b"0" * 2048, "application/pdf"))]).json()
    res = wait_job(c, job["id"])
    assert res["status"] == "done" and res["results"][0]["score"] >= 0
    assert "quá lớn" in c.get(f"/api/scans/{res['results'][0]['scan_id']}").json()["errors"][0]


# ------------------------------------------------------------------ CLI
def test_cli_scan_exit_codes_and_json(samples, capsys):
    assert cli.main(["scan", str(samples["benign"]), "--no-vt", "--no-history", "--fail-on", "suspicious"]) == 0
    assert cli.main(["scan", str(samples["links"]), "--no-vt", "--no-history", "--fail-on", "suspicious"]) == 2
    capsys.readouterr()
    assert cli.main(["scan", str(samples["js_openaction"]), "--no-vt", "--no-history", "--json", "--fail-on", "malicious"]) == 3
    data = json.loads(capsys.readouterr().out)
    assert data["risk"]["verdict"] == "MALICIOUS"


def test_cli_batch_directory_and_reports(samples, tmp_path, capsys):
    folder = os.path.dirname(samples["benign"])
    assert cli.main(["scan", folder, "-R", "--no-vt", "--report", "all", "--out-dir", str(tmp_path / "r")]) == 0
    out = capsys.readouterr().out
    assert "Tổng kết" in out
    assert len(list((tmp_path / "r").glob("*_report.json"))) >= 5
    assert cli.main(["history", "list"]) == 0


def test_cli_legacy_flags():
    assert cli.translate_legacy(["-hc", "a.pdf"]) == ["hash", "a.pdf"]
    assert cli.translate_legacy(["-r", "a.pdf"]) == ["scan", "a.pdf", "--report", "pdf"]
    assert cli.translate_legacy(["--set-api-key"]) == ["config", "set-key"]
    assert cli.translate_legacy(["scan", "x"]) == ["scan", "x"]


def test_cli_single_module_commands_do_not_pollute_history(samples, capsys):
    from core.history_db import HistoryDB
    assert cli.main(["js", str(samples["js_openaction"]), "--no-vt"]) == 0
    assert HistoryDB().stats()["total"] == 0
    assert "OpenAction" in capsys.readouterr().out


def test_cli_config(capsys):
    assert cli.main(["config", "set-limit", "33"]) == 0
    assert cli.main(["config", "status"]) == 0
    assert "33" in capsys.readouterr().out
    assert cli.main(["config", "set-limit", "0"]) == 1
