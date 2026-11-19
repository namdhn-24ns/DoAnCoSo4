"""Web Dashboard cục bộ (FastAPI). Chỉ lắng nghe 127.0.0.1 theo mặc định.

Bảo mật (quan trọng với một công cụ ATTT):
* ``HostGuardMiddleware`` chặn request có header Host không phải localhost (chống DNS rebinding).
* Với phương thức thay đổi dữ liệu (POST/PUT/DELETE), nếu có header Origin thì phải cùng host
  (chống một trang web độc hại gọi vào localhost để xoá/ghi API key).
* File tải lên được lưu vào thư mục tạm riêng, không bao giờ thực thi, xoá sau khi quét.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from core import __version__, config_manager
from core.analyzer import analyze_pdf, error_result
from core.cache import VTCache
from core.history_db import HistoryDB
from core.models import AnalysisOptions
from core.report_generator import FORMATS, generate_report
from core.utils import collect_pdf_files, data_dir, safe_filename
from core.vt_client import VirusTotalClient
from core.yara_scanner import YaraScanner

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
MAX_UPLOAD_MB = 100
MAX_FILES_PER_JOB = 2000
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
VENDOR_DIR = "vendor"  # CSS/JS/font đã đóng gói sẵn trong static/vendor (chạy offline)
CDN = {
    "tailwind_js": "https://cdn.tailwindcss.com/3.4.17",
    "chart": "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js",
    "fonts": "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&family=Newsreader:opsz,wght@6..72,500;6..72,600&display=swap",
}


# ---------------------------------------------------------------- mô hình request
class ScanPathBody(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    recursive: bool = True
    check_vt: bool = False


class ApiKeyBody(BaseModel):
    api_key: str = Field(min_length=1, max_length=128)


class SettingsBody(BaseModel):
    api_limit: Optional[int] = None
    cache_enabled: Optional[bool] = None
    cache_ttl_file_hours: Optional[float] = None
    cache_ttl_url_hours: Optional[float] = None


# ---------------------------------------------------------------- job nền
class Job:
    def __init__(self, total: int):
        self.id = uuid.uuid4().hex[:12]
        self.status = "queued"
        self.total = total
        self.done = 0
        self.overall = 0
        self.current = ""
        self.stage = ""
        self.results: List[dict] = []
        self.error: Optional[str] = None
        self.cancel = False
        self.created = time.time()

    def to_dict(self) -> dict:
        return {"id": self.id, "status": self.status, "total": self.total, "done": self.done,
                "overall": self.overall, "current": self.current, "stage": self.stage,
                "results": self.results, "error": self.error}


class HostGuardMiddleware:
    """ASGI middleware thuần (không dùng BaseHTTPMiddleware để tránh vấn đề streaming upload)."""

    def __init__(self, app, extra_hosts=()):
        self.app = app
        self.allowed = LOCAL_HOSTS | {h.lower() for h in extra_hosts}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = self._host(headers.get("host", ""))
        if host not in self.allowed:
            return await self._deny(send, 403, "Host không được phép (chỉ chấp nhận localhost).")
        if scope["method"] in ("POST", "PUT", "DELETE", "PATCH"):
            origin = headers.get("origin")
            if origin and origin != "null" and self._host(urlparse(origin).netloc) not in self.allowed:
                return await self._deny(send, 403, "Origin không được phép.")
            if origin == "null":
                return await self._deny(send, 403, "Origin không được phép.")
        return await self.app(scope, receive, send)

    @staticmethod
    def _host(value: str) -> str:
        value = value.strip().lower()
        if value.startswith("["):
            return value.split("]")[0] + "]"
        return value.rsplit(":", 1)[0] if value.count(":") == 1 else value

    @staticmethod
    async def _deny(send, status: int, message: str):
        body = ('{"detail":"%s"}' % message).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def create_app(extra_hosts=()) -> FastAPI:
    app = FastAPI(title="PDFChecker", version=__version__, docs_url=None, redoc_url=None)
    app.add_middleware(HostGuardMiddleware, extra_hosts=extra_hosts)
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    history = HistoryDB()
    jobs: Dict[str, Job] = {}
    lock = threading.Lock()
    yara_scanner = YaraScanner()

    # ------------------------------------------------------------ trang chính
    @app.get("/")
    def index(request: Request):
        static = BASE_DIR / "static" / VENDOR_DIR
        local = lambda name: (static / name).exists()  # noqa: E731
        assets = {
            "tailwind_css": f"/static/{VENDOR_DIR}/tailwind.css" if local("tailwind.css") else None,
            "tailwind_js": None if local("tailwind.css") else CDN["tailwind_js"],
            "chart": f"/static/{VENDOR_DIR}/chart.umd.min.js" if local("chart.umd.min.js") else CDN["chart"],
            "fonts": f"/static/{VENDOR_DIR}/fonts.css" if local("fonts.css") else CDN["fonts"],
        }
        return templates.TemplateResponse(request, "index.html", {"assets": assets, "version": __version__})

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "yara": yara_scanner.status()["available"]}

    # ------------------------------------------------------------ quét
    def _make_options(check_vt: bool) -> AnalysisOptions:
        settings = config_manager.load_settings()
        return AnalysisOptions(check_virustotal=bool(check_vt and config_manager.has_api_key()),
                               use_cache=settings["cache_enabled"], max_file_mb=MAX_UPLOAD_MB)

    def _run_job(job: Job, items: List[dict], options: AnalysisOptions, cleanup: Optional[Path]):
        job.status = "running"
        try:
            client = VirusTotalClient.from_config(use_cache=options.use_cache) if options.check_virustotal else None
            for index, item in enumerate(items):
                if job.cancel:
                    job.status = "cancelled"
                    break
                job.current = item["name"]

                def on_progress(ev, _i=index):
                    job.stage = ev.get("stage", "")
                    job.overall = int(((_i + ev.get("percent", 0) / 100) / max(job.total, 1)) * 100)

                if item.get("error"):
                    res = error_result(item["name"], item["error"], options)
                else:
                    res = analyze_pdf(item["path"], options, client, yara_scanner, progress=on_progress,
                                      original_mtime=item.get("mtime"))
                if item.get("upload"):
                    res["file"]["name"] = item["name"]
                    res["file"]["path"] = f"(tải lên) {item['name']}"
                scan_id = history.add_scan(res)
                job.results.append({"scan_id": scan_id, "name": res["file"]["name"],
                                    "score": res["risk"]["score"], "verdict": res["risk"]["verdict"],
                                    "verdict_vi": res["risk"]["verdict_vi"]})
                job.done = index + 1
                job.overall = int(job.done / max(job.total, 1) * 100)
            if job.status == "running":
                job.status = "done"
        except Exception as e:  # noqa: BLE001
            logger.exception("Job lỗi")
            job.status, job.error = "error", f"{type(e).__name__}: {e}"
        finally:
            if cleanup:
                shutil.rmtree(cleanup, ignore_errors=True)

    def _start(job: Job, items, options, cleanup=None):
        with lock:
            for old in [j for j in jobs.values() if time.time() - j.created > 3600]:
                jobs.pop(old.id, None)
            jobs[job.id] = job
        threading.Thread(target=_run_job, args=(job, items, options, cleanup), daemon=True).start()
        return job.to_dict()

    @app.post("/api/scan")
    async def scan_upload(files: List[UploadFile] = File(...), last_modified: List[str] = Form(default=[]),
                          check_vt: bool = Form(False)):
        if not files:
            raise HTTPException(400, "Chưa chọn file.")
        if len(files) > MAX_FILES_PER_JOB:
            raise HTTPException(400, f"Tối đa {MAX_FILES_PER_JOB} file mỗi lần quét.")
        job = Job(len(files))
        tmp = Path(tempfile.mkdtemp(prefix=f"scan_{job.id}_", dir=data_dir()))
        items = []
        limit = MAX_UPLOAD_MB * 1024 * 1024
        for i, up in enumerate(files):
            display = Path(up.filename or f"file_{i}").name
            dest = tmp / f"{i:04d}_{safe_filename(display, 'upload')}"
            size, too_big = 0, False
            with open(dest, "wb") as out:
                while chunk := await up.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        too_big = True
                        break
                    out.write(chunk)
            item = {"name": display, "path": str(dest), "upload": True}
            if too_big:
                dest.unlink(missing_ok=True)
                item["error"] = f"File quá lớn (giới hạn {MAX_UPLOAD_MB} MB)"
            try:
                if i < len(last_modified) and last_modified[i]:
                    item["mtime"] = float(last_modified[i]) / 1000.0  # File.lastModified (ms)
            except ValueError:
                pass
            items.append(item)
        return _start(job, items, _make_options(check_vt), cleanup=tmp)

    @app.post("/api/scan-path")
    def scan_path(body: ScanPathBody):
        target = Path(body.path).expanduser()
        if not target.exists():
            raise HTTPException(404, f"Không tìm thấy đường dẫn: {body.path}")
        paths = collect_pdf_files(str(target), recursive=body.recursive, limit=MAX_FILES_PER_JOB)
        if not paths:
            raise HTTPException(404, "Không tìm thấy file PDF nào ở đường dẫn này.")
        job = Job(len(paths))
        items = [{"name": p.name, "path": str(p)} for p in paths]
        return _start(job, items, _make_options(body.check_vt))

    @app.get("/api/jobs/{job_id}")
    def job_status(job_id: str):
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Không tìm thấy tiến trình.")
        return job.to_dict()

    @app.post("/api/jobs/{job_id}/cancel")
    def job_cancel(job_id: str):
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Không tìm thấy tiến trình.")
        job.cancel = True
        return {"ok": True}

    # ------------------------------------------------------------ lịch sử
    @app.get("/api/scans")
    def list_scans(limit: int = 100, offset: int = 0, q: Optional[str] = None):
        return {"items": history.list_scans(min(limit, 500), max(offset, 0), q)}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int):
        scan = history.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Không tìm thấy bản ghi quét.")
        return scan

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: int):
        if not history.delete_scan(scan_id):
            raise HTTPException(404, "Không tìm thấy bản ghi quét.")
        return {"ok": True}

    @app.delete("/api/scans")
    def clear_scans():
        return {"deleted": history.clear()}

    @app.get("/api/scans/{scan_id}/report")
    def report(scan_id: int, fmt: str = "pdf", defang: bool = True):
        if fmt not in FORMATS:
            raise HTTPException(400, f"Định dạng không hỗ trợ. Chọn: {', '.join(FORMATS)}")
        scan = history.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Không tìm thấy bản ghi quét.")
        with tempfile.TemporaryDirectory(dir=data_dir()) as tmp:
            info = generate_report(scan, fmt, out_path=str(Path(tmp) / f"report.{fmt}"), defang=defang)
            body = Path(info["path"]).read_bytes()
        stem = safe_filename(Path(scan["file"]["name"]).stem, "pdf")
        media = {"pdf": "application/pdf", "html": "text/html; charset=utf-8", "json": "application/json"}[fmt]
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{stem}_report.{fmt}"',
            "X-Report-SHA256": info["sha256"]})

    @app.get("/api/stats")
    def stats():
        cache = VTCache()
        return {"history": history.stats(), "vt_usage": cache.usage_today(),
                "cache": {"entries": cache.stats()["entries"]},
                "latest": (history.list_scans(1) or [None])[0]}

    # ------------------------------------------------------------ cài đặt
    def _settings_payload() -> dict:
        status = config_manager.get_config_status()
        cache = VTCache().stats()
        status.update({
            "api_key_masked": config_manager.get_masked_api_key() if status["api_key_set"] else "",
            "cache": cache, "yara": yara_scanner.status(), "version": __version__,
            "max_api_limit": config_manager.MAX_API_LIMIT,
        })
        return status

    @app.get("/api/settings")
    def get_settings():
        return _settings_payload()

    @app.put("/api/settings")
    def put_settings(body: SettingsBody):
        ok, msg = config_manager.save_settings(body.model_dump(exclude_none=True))
        if not ok:
            raise HTTPException(400, msg)
        return {"message": msg, **_settings_payload()}

    @app.put("/api/settings/api-key")
    def put_api_key(body: ApiKeyBody):
        ok, msg = config_manager.set_api_key_secure(body.api_key)
        if not ok:
            raise HTTPException(400, msg)
        return {"message": msg, **_settings_payload()}

    @app.delete("/api/settings/api-key")
    def delete_api_key():
        ok, msg = config_manager.remove_api_key()
        if not ok:
            raise HTTPException(400, msg)
        return {"message": msg, **_settings_payload()}

    @app.post("/api/settings/api-key/test")
    def test_api_key():
        client = VirusTotalClient.from_config(use_cache=False)
        return client.verify_key()

    @app.delete("/api/cache")
    def clear_cache():
        return {"deleted": VTCache().clear()}

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        logger.exception("Lỗi không xử lý")
        return JSONResponse({"detail": f"Lỗi máy chủ: {type(exc).__name__}"}, status_code=500)

    return app


def run(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> None:
    import uvicorn
    if open_browser:
        import webbrowser
        threading.Timer(1.0, lambda: webbrowser.open(f"http://{host}:{port}")).start()
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")
