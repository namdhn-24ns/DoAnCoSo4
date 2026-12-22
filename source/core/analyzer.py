"""Bộ điều phối phân tích: một điểm vào duy nhất cho CLI và Web.

``analyze_pdf`` chạy mọi module trên một file; ``analyze_many`` quét hàng loạt (nhiều file hoặc
cả thư mục). Toàn bộ nằm trong ``TimestampGuard`` nên dấu vết thời gian của file nghi ngờ được
khôi phục sau phân tích.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, List, Optional

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from ._compat import fitz
from .embedded_analyzer import analyze_embedded
from .forensics import TimestampGuard
from .hash_checker import calculate_file_hashes
from .javascript_detector import extract_javascript_from_pdf
from .link_extractor import analyze_links
from .metadata_analyzer import analyze_pdf_metadata
from .models import AnalysisOptions
from .risk_scorer import collect_iocs, score
from .structure_scanner import build_corpus, scan_structure
from .utils import (find_pdf_header, human_size, read_head, sniff_file_type, validate_pdf_file)
from .vt_client import VirusTotalClient
from .yara_scanner import YaraScanner

logger = logging.getLogger(__name__)

ProgressCb = Optional[Callable[[dict], None]]
MAX_YARA_RAW = 50 * 1024 * 1024


def _antivirus_hint(exc: BaseException) -> Optional[str]:
    """Nhận diện lỗi mở file do antivirus chặn trên Windows (Errno 22 / WinError 225)."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, OSError) and (getattr(exc, "winerror", None) == 225 or exc.errno == 22):
            return ("Hệ điều hành từ chối mở file (Errno 22 / WinError 225). Nguyên nhân thường gặp là "
                    "antivirus (Windows Defender) đang chặn file này; kiểm tra bằng Get-MpThreatDetection "
                    "hoặc loại trừ thư mục chứa mẫu. Kết quả này KHÔNG có nghĩa file an toàn.")
        exc = exc.__cause__ or exc.__context__
    return None


def _emit(cb: ProgressCb, **event) -> None:
    if cb:
        try:
            cb(event)
        except Exception:  # noqa: BLE001 - callback của UI không được làm hỏng phân tích
            logger.debug("progress callback lỗi", exc_info=True)


def _base_result(path: str, options: AnalysisOptions) -> dict:
    p = Path(path)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "scan_id": None,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "operator": options.operator,
        "duration_ms": 0,
        "file": {"name": p.name, "path": str(p.resolve()) if p.exists() else str(p), "size": 0,
                 "size_human": "0 B", "valid_pdf": None, "analysis_failed": False, "detected_type": None,
                 "pdf_header_offset": None, "invalid_reason": None, "executable_disguised": False},
        "hashes": None,
        "virustotal": {"enabled": False, "file": None, "lookups": 0, "requests": 0, "cache_hits": 0},
        "metadata": None, "structure": None, "javascript": None, "links": None,
        "embedded": None, "yara": {"enabled": options.run_yara, "available": False, "matches": [], "status": None},
        "risk": None, "iocs": None, "forensics": None, "errors": [], "warnings": [],
    }


def _finish(result: dict, started: float) -> dict:
    result["risk"] = score(result)
    result["iocs"] = collect_iocs(result)
    result["duration_ms"] = int((time.perf_counter() - started) * 1000)
    return result


def error_result(path: str, message: str, options: Optional[AnalysisOptions] = None) -> dict:
    """Kết quả hợp lệ (có điểm rủi ro) cho trường hợp không phân tích được."""
    started = time.perf_counter()
    result = _base_result(path, options or AnalysisOptions())
    result["errors"].append(message)
    result["file"]["invalid_reason"] = message
    result["file"]["analysis_failed"] = True
    return _finish(result, started)


def analyze_pdf(path: str, options: Optional[AnalysisOptions] = None,
                vt_client: Optional[VirusTotalClient] = None,
                yara_scanner: Optional[YaraScanner] = None,
                progress: ProgressCb = None, original_mtime: Optional[float] = None) -> dict:
    """Phân tích tĩnh một file PDF và trả về dict kết quả đầy đủ (JSON-serializable).

    ``original_mtime``: dùng cho file tải lên qua web - đặt lại mtime của bản sao tạm theo mtime gốc
    của file phía trình duyệt trước khi phân tích, để metadata hệ thống phản ánh đúng file gốc.
    """
    options = options or AnalysisOptions()
    started = time.perf_counter()
    result = _base_result(path, options)
    path = str(path)

    if not os.path.isfile(path):
        return error_result(path, f"Không tìm thấy file: {path}", options)

    if original_mtime:
        try:
            os.utime(path, (original_mtime, original_mtime))
        except OSError:
            result["warnings"].append("Không đặt lại được mtime gốc cho bản sao tạm.")

    try:
        with TimestampGuard(path, verify_hash=options.verify_integrity) as guard:
            _analyze_inner(path, options, result, vt_client, yara_scanner, progress, guard)
        result["forensics"] = guard.report()
    except Exception as e:  # noqa: BLE001
        logger.exception("Lỗi phân tích %s", path)
        result["errors"].append(f"Lỗi phân tích: {type(e).__name__}: {e}")
        result["file"]["analysis_failed"] = True
        hint = _antivirus_hint(e)
        if hint:
            result["errors"].append(hint)
    _emit(progress, stage="score", file=result["file"]["name"], percent=95)
    return _finish(result, started)


def _analyze_inner(path: str, options: AnalysisOptions, result: dict, vt_client,
                   yara_scanner, progress: ProgressCb, guard: TimestampGuard) -> None:
    name = result["file"]["name"]
    st = os.stat(path)
    result["file"]["size"] = st.st_size
    result["file"]["size_human"] = human_size(st.st_size)

    _emit(progress, stage="hash", file=name, percent=5)
    result["hashes"] = calculate_file_hashes(path)
    guard.expect_sha256(result["hashes"]["SHA-256"])

    head = read_head(path, 4096)
    sniff = sniff_file_type(head)
    result["file"]["detected_type"] = sniff["label"]
    offset = find_pdf_header(head)
    result["file"]["pdf_header_offset"] = offset if offset >= 0 else None

    ok, reason = validate_pdf_file(path, options.max_file_mb)
    result["file"]["valid_pdf"] = ok
    if not ok:
        result["file"]["invalid_reason"] = reason
        result["file"]["executable_disguised"] = bool(sniff["executable"])
        result["errors"].append(reason)

    # --- VirusTotal (hash của chính file)
    client = vt_client
    if options.check_virustotal:
        if client is None:
            client = VirusTotalClient.from_config(use_cache=options.use_cache)
        if options.vt_lookup_limit is not None:
            client.api_limit = options.vt_lookup_limit
        client.lookups_made = 0
        base_requests, base_hits = client.requests_made, client.cache_hits
        _emit(progress, stage="virustotal", file=name, percent=12)
        result["virustotal"]["enabled"] = client.enabled
        result["virustotal"]["file"] = client.lookup_file(result["hashes"]["SHA-256"])
    else:
        client, base_requests, base_hits = None, 0, 0

    if not ok:
        _finish_vt(result, client, base_requests, base_hits)
        return

    # --- Đọc dữ liệu thô và mở tài liệu một lần
    with open(path, "rb") as f:
        raw = f.read()
    doc = None
    try:
        doc = fitz.open(path)
        if getattr(doc, "needs_pass", False):
            result["warnings"].append("PDF yêu cầu mật khẩu: chỉ phân tích được trên byte thô.")
            doc.close()
            doc = None
    except Exception as e:  # noqa: BLE001
        result["warnings"].append(f"PyMuPDF không mở được PDF (có thể bị hỏng cố ý): {e}")
        doc = None

    try:
        _emit(progress, stage="metadata", file=name, percent=22)
        result["metadata"] = analyze_pdf_metadata(path, doc=doc, file_stats=st, raw=raw) if doc is not None else None
        if result["metadata"] is None:
            result["warnings"].append("Không đọc được metadata.")

        _emit(progress, stage="structure", file=name, percent=35)
        result["structure"] = scan_structure(raw, doc)

        _emit(progress, stage="javascript", file=name, percent=48)
        result["javascript"] = extract_javascript_from_pdf(doc=doc, raw=raw)
        if result["metadata"]:
            result["metadata"]["content_info"]["has_javascript"] = result["javascript"]["has_javascript"]

        scanner = None
        if options.run_yara:
            scanner = yara_scanner or YaraScanner(options.rules_dir)
            result["yara"]["status"] = scanner.status()
            result["yara"]["available"] = scanner.available

        _emit(progress, stage="embedded", file=name, percent=58)
        result["embedded"] = analyze_embedded(
            doc, vt_client=client, check_vt=options.check_virustotal, yara_scanner=scanner,
            extract_dir=options.extract_dir)

        _emit(progress, stage="links", file=name, percent=70)
        js_urls = sorted({u for s in result["javascript"]["javascript_sources"] for u in s["iocs"]["urls"]})
        result["links"] = analyze_links(doc, vt_client=client, check_vt=options.check_virustotal,
                                        extra_urls=js_urls) if doc is not None else {
            "count": 0, "links": [], "domains": [], "flagged_count": 0, "vt_checked": 0, "vt_skipped": 0}

        if scanner is not None and scanner.available:
            _emit(progress, stage="yara", file=name, percent=82)
            targets = {"file (byte thô)": raw[:MAX_YARA_RAW]}
            if doc is not None:
                targets["objects đã giải nén"] = build_corpus(doc)
            for s in result["javascript"]["javascript_sources"]:
                targets[f"JavaScript #{s['id']}"] = (s["full_content"] + "\n" + s["deobfuscated"]).encode("utf-8", "replace")
            result["yara"]["matches"] = scanner.scan_targets(targets)
    finally:
        if doc is not None:
            doc.close()
    _finish_vt(result, client, base_requests, base_hits)


def _finish_vt(result: dict, client, base_requests: int, base_hits: int) -> None:
    if client is not None:
        result["virustotal"]["lookups"] = client.lookups_made
        result["virustotal"]["requests"] = client.requests_made - base_requests
        result["virustotal"]["cache_hits"] = client.cache_hits - base_hits


# ---------------------------------------------------------------- quét hàng loạt
def analyze_many(paths: Iterable[str], options: Optional[AnalysisOptions] = None,
                 vt_client: Optional[VirusTotalClient] = None,
                 yara_scanner: Optional[YaraScanner] = None, progress: ProgressCb = None,
                 should_cancel: Optional[Callable[[], bool]] = None,
                 on_result: Optional[Callable[[dict], None]] = None) -> List[dict]:
    """Quét lần lượt nhiều file. PyMuPDF không an toàn đa luồng nên chạy tuần tự.

    ``on_result`` được gọi ngay khi mỗi file xong (CLI/Web dùng để lưu lịch sử và cập nhật UI).
    Dùng chung một client VirusTotal và một YaraScanner cho cả lô (biên dịch luật một lần).
    """
    options = options or AnalysisOptions()
    items = [str(p) for p in paths]
    total = len(items)
    if options.check_virustotal and vt_client is None:
        vt_client = VirusTotalClient.from_config(use_cache=options.use_cache)
    if options.run_yara and yara_scanner is None:
        yara_scanner = YaraScanner(options.rules_dir)
    results: List[dict] = []
    for index, path in enumerate(items):
        if should_cancel and should_cancel():
            break

        def sub(event: dict, _i=index) -> None:
            event.update(index=_i + 1, total=total,
                         overall=int(((_i + event.get("percent", 0) / 100) / max(total, 1)) * 100))
            _emit(progress, **event)

        try:
            res = analyze_pdf(path, options, vt_client, yara_scanner, progress=sub)
        except Exception as e:  # noqa: BLE001
            res = error_result(path, f"{type(e).__name__}: {e}", options)
        results.append(res)
        if on_result:
            on_result(res)
        _emit(progress, stage="file_done", file=res["file"]["name"], index=index + 1, total=total,
              overall=int((index + 1) / max(total, 1) * 100), percent=100,
              score=res["risk"]["score"], verdict=res["risk"]["verdict"])
    return results
