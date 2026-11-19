"""PDFChecker - điểm vào dòng lệnh (CLI) và trình khởi chạy Web Dashboard.

Ví dụ:
    python main.py scan file.pdf                      # phân tích đầy đủ
    python main.py scan thu_muc/ -R --report pdf      # quét hàng loạt, xuất báo cáo PDF
    python main.py scan a.pdf --vt --report json html
    python main.py web                                # mở giao diện web
    python main.py config set-key                     # lưu VirusTotal API key vào keyring

Các cờ phiên bản 1.x (-hc, -l, -m, -js, -r, --set-api-key...) vẫn được hỗ trợ.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import List, Optional

from core import __version__, config_manager
from core.analyzer import analyze_many
from core.cache import VTCache
from core.history_db import HistoryDB
from core.models import AnalysisOptions
from core.report_generator import FORMATS, generate_report
from core.utils import collect_pdf_files, get_confirmation, mask_secret
from core.vt_client import VirusTotalClient
from core.yara_scanner import YaraScanner

import cli_render as view

VERDICT_RANK = {"SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}

# cờ cũ (1.x) -> lệnh mới
_LEGACY_CMD = {"-hc": "hash", "--hash-checker": "hash", "-l": "links", "--links": "links",
               "-m": "metadata", "--metadata": "metadata", "-js": "js", "--javascript": "js"}
_LEGACY_FLAG = {"--set-api-key": ["config", "set-key"], "--remove-api-key": ["config", "remove-key"],
                "--show-api-key": ["config", "show-key"], "--edit-api-limit": ["config", "set-limit"]}


def translate_legacy(argv: List[str]) -> List[str]:
    if not argv:
        return argv
    head = argv[0]
    if head in _LEGACY_CMD and len(argv) >= 2:
        return [_LEGACY_CMD[head], argv[1], *argv[2:]]
    if head in ("-r", "--report") and len(argv) >= 2 and not argv[1].startswith("-"):
        return ["scan", argv[1], "--report", "pdf", *argv[2:]]
    if head in _LEGACY_FLAG:
        return _LEGACY_FLAG[head] + argv[1:]
    return argv


def _ask(prompt: str) -> str:
    return input(prompt)


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pdfchecker", description="PDFChecker: phân tích tĩnh và phát hiện mã độc trong PDF")
    p.add_argument("--version", action="version", version=f"PDFChecker {__version__}")
    sub = p.add_subparsers(dest="command", metavar="LỆNH")

    def add_scan_opts(sp, report=True):
        sp.add_argument("paths", nargs="+", metavar="PATH", help="File PDF hoặc thư mục")
        sp.add_argument("-R", "--recursive", action="store_true", help="Duyệt cả thư mục con")
        vt = sp.add_mutually_exclusive_group()
        vt.add_argument("--vt", dest="vt", action="store_true", default=None, help="Tra cứu VirusTotal")
        vt.add_argument("--no-vt", dest="vt", action="store_false", help="Không tra cứu VirusTotal")
        sp.add_argument("--no-cache", action="store_true", help="Bỏ qua cache VirusTotal")
        sp.add_argument("--no-yara", action="store_true", help="Không quét bằng YARA")
        sp.add_argument("--rules-dir", help="Thư mục luật YARA (mặc định: rules/)")
        sp.add_argument("--extract-dir", help="Trích file nhúng vào thư mục cách ly này")
        sp.add_argument("--no-history", action="store_true", help="Không lưu vào lịch sử quét")
        sp.add_argument("--json", action="store_true", dest="json_out", help="In kết quả JSON ra stdout")

    s = sub.add_parser("scan", help="Phân tích đầy đủ một hoặc nhiều file/thư mục")
    add_scan_opts(s)
    s.add_argument("--report", nargs="+", choices=list(FORMATS) + ["all"], metavar="FMT", help="Xuất báo cáo: pdf html json all")
    s.add_argument("--out-dir", help="Thư mục lưu báo cáo (mặc định ./reports)")
    s.add_argument("--no-defang", action="store_true", help="Không defang URL trong báo cáo")
    s.add_argument("--operator", help="Tên người thực hiện, ghi vào báo cáo")
    s.add_argument("--fail-on", choices=["suspicious", "malicious"], help="Thoát mã khác 0 nếu kết luận ≥ mức này (dùng cho CI)")

    for name, helptext in (("hash", "Tính MD5/SHA-1/SHA-256 (và tra VirusTotal)"), ("links", "Trích xuất và kiểm tra liên kết"),
                           ("metadata", "Đọc metadata và pháp y"), ("js", "Phát hiện và giải mã JavaScript"),
                           ("structure", "Quét keyword nguy hiểm, entropy, YARA"), ("embedded", "Phân tích tệp nhúng")):
        sp = sub.add_parser(name, help=helptext)
        add_scan_opts(sp)
        sp.add_argument("--no-defang", action="store_true")

    w = sub.add_parser("web", help="Khởi chạy Web Dashboard cục bộ")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--no-browser", action="store_true", help="Không tự mở trình duyệt")

    cfg = sub.add_parser("config", help="Quản lý API key và cài đặt")
    cs = cfg.add_subparsers(dest="config_cmd", required=True)
    cs.add_parser("set-key", help="Nhập và lưu API key vào keyring")
    cs.add_parser("remove-key", help="Xoá API key")
    cs.add_parser("show-key", help="Hiện API key (đã che)")
    cs.add_parser("test-key", help="Kiểm tra API key với VirusTotal")
    cs.add_parser("status", help="Xem trạng thái cấu hình")
    lim = cs.add_parser("set-limit", help="Đặt giới hạn tra cứu VirusTotal mỗi lần quét")
    lim.add_argument("value", nargs="?", type=int)

    h = sub.add_parser("history", help="Lịch sử quét")
    hs = h.add_subparsers(dest="history_cmd", required=True)
    hl = hs.add_parser("list", help="Liệt kê")
    hl.add_argument("-n", type=int, default=20)
    hsh = hs.add_parser("show", help="Xem một bản ghi")
    hsh.add_argument("id", type=int)
    hd = hs.add_parser("delete", help="Xoá một bản ghi")
    hd.add_argument("id", type=int)
    hs.add_parser("clear", help="Xoá toàn bộ lịch sử")

    ca = sub.add_parser("cache", help="Cache VirusTotal")
    cas = ca.add_subparsers(dest="cache_cmd", required=True)
    cas.add_parser("stats", help="Thống kê")
    cas.add_parser("clear", help="Xoá cache")
    return p


# ---------------------------------------------------------------- phân tích
def _gather(args) -> List[Path]:
    files: List[Path] = []
    for target in args.paths:
        found = collect_pdf_files(target, recursive=args.recursive)
        if not found:
            print(f"Không tìm thấy file PDF: {target}", file=sys.stderr)
        files.extend(found)
    seen, unique = set(), []
    for f in files:
        key = str(f.resolve())
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _decide_vt(args) -> bool:
    has_key = config_manager.has_api_key()
    if args.vt is False:
        return False
    if args.vt is True:
        if not has_key:
            print("Chưa có VirusTotal API key. Chạy: python main.py config set-key", file=sys.stderr)
            return False
        return True
    if has_key and sys.stdin.isatty() and sys.stdout.isatty():
        return get_confirmation("Tra cứu hash/URL/file nhúng trên VirusTotal?", _ask, default=False)
    return False


def cmd_analysis(args) -> int:
    files = _gather(args)
    if not files:
        return 1
    color = view.use_color()
    options = AnalysisOptions(check_virustotal=_decide_vt(args), use_cache=not args.no_cache,
                              run_yara=(not args.no_yara) and args.command in ("scan", "structure", "embedded"),
                              rules_dir=args.rules_dir, extract_dir=args.extract_dir,
                              operator=getattr(args, "operator", None))
    quiet = args.json_out or not sys.stderr.isatty()

    def progress(ev: dict) -> None:
        if quiet or ev.get("stage") == "file_done":
            return
        print(f"\r  [{ev.get('index', 1)}/{ev.get('total', 1)}] {ev.get('stage', ''):<11}{ev.get('file', '')[:50]:<50}",
              end="", file=sys.stderr, flush=True)

    history = None if (args.no_history or args.command != "scan") else HistoryDB()
    results: List[dict] = []

    def on_result(res: dict) -> None:
        if history is not None:
            res["scan_id"] = history.add_scan(res)
        results.append(res)

    analyze_many([str(f) for f in files], options, progress=progress, on_result=on_result)
    if not quiet:
        print("\r" + " " * 90 + "\r", end="", file=sys.stderr)

    if args.json_out:
        print(json.dumps(results if len(results) > 1 else results[0], ensure_ascii=False, indent=2))
    else:
        for res in results:
            _render(args, res, color)
        if len(results) > 1:
            _render_batch_table(results, color)

    if args.command == "scan" and args.report:
        fmts = list(FORMATS) if "all" in args.report else args.report
        for res in results:
            for fmt in dict.fromkeys(fmts):
                try:
                    info = generate_report(res, fmt, defang=not args.no_defang, operator=args.operator,
                                           out_dir=args.out_dir)
                    print(f"Báo cáo {fmt.upper()}: {info['path']}\n  SHA-256: {info['sha256']}", file=sys.stderr)
                except Exception as e:  # noqa: BLE001
                    print(f"Không tạo được báo cáo {fmt}: {e}", file=sys.stderr)

    worst = max((VERDICT_RANK[r["risk"]["verdict"]] for r in results), default=0)
    threshold = {"suspicious": 1, "malicious": 2}.get(getattr(args, "fail_on", None) or "", None)
    if threshold is not None and worst >= threshold:
        return 2 + (worst - 1)  # 2 = nghi ngờ, 3 = nguy hiểm
    return 0


def _render(args, res: dict, color: bool) -> None:
    cmd = args.command
    defang = not getattr(args, "no_defang", False)
    if cmd == "scan":
        view.render_summary(res, color)
        view.render_hashes(res, color)
        view.render_structure(res, color)
        view.render_yara(res, color)
        view.render_js(res, color)
        view.render_embedded(res, color)
        view.render_links(res, color, defang)
        view.render_metadata(res, color)
        view.render_forensics(res, color)
    elif cmd == "hash":
        print(view.c(f"\n{res['file']['name']}", "bold", color))
        view.render_hashes(res, color)
    elif cmd == "links":
        view.render_links(res, color, defang)
    elif cmd == "metadata":
        view.render_metadata(res, color)
        view.render_forensics(res, color)
    elif cmd == "js":
        view.render_js(res, color)
    elif cmd == "structure":
        view.render_structure(res, color)
        view.render_yara(res, color)
    elif cmd == "embedded":
        view.render_embedded(res, color)


def _render_batch_table(results: List[dict], color: bool) -> None:
    view.hr(f"Tổng kết {len(results)} file", color)
    for r in results:
        k = r["risk"]
        v = view.c(f"{k['verdict']:<10}", view.VERDICT_COLOR[k["verdict"]], color)
        print(f" {k['score']:>3}  {v}  {r['file']['name']}")


# ---------------------------------------------------------------- config / history / cache
def cmd_config(args) -> int:
    c = args.config_cmd
    if c == "set-key":
        print("Nhập VirusTotal API key (64 ký tự hex). Ký tự nhập vào sẽ được ẩn.")
        try:
            key = getpass.getpass("API key: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nĐã huỷ.")
            return 1
        ok, msg = config_manager.set_api_key_secure(key)
        print(("Thành công: " if ok else "Lỗi: ") + msg)
        return 0 if ok else 1
    if c == "remove-key":
        if not get_confirmation("Xoá VirusTotal API key khỏi keyring?", _ask):
            print("Đã huỷ.")
            return 0
        ok, msg = config_manager.remove_api_key()
        print(("Thành công: " if ok else "Lỗi: ") + msg)
        return 0 if ok else 1
    if c == "show-key":
        try:
            ok, key = config_manager.get_api_key()
        except config_manager.ConfigError as e:
            print(f"Lỗi: {e}")
            return 1
        print(f"API key: {mask_secret(key)}" if ok else f"Lỗi: {key}")
        return 0 if ok else 1
    if c == "test-key":
        r = VirusTotalClient.from_config(use_cache=False).verify_key()
        print(("Hợp lệ. " if r["valid"] else "Không hợp lệ: ") + r["message"])
        if r.get("daily"):
            print(f"Hôm nay đã dùng {r['daily']['used']}/{r['daily']['allowed']} request")
        return 0 if r["valid"] else 1
    if c == "set-limit":
        value = args.value
        if value is None:
            _, cur = config_manager.get_api_limit()
            raw = input(f"Giới hạn hiện tại: {cur}. Nhập giá trị mới (1-{config_manager.MAX_API_LIMIT}): ").strip()
            if not raw:
                return 0
            try:
                value = int(raw)
            except ValueError:
                print("Lỗi: cần nhập số nguyên.")
                return 1
        ok, msg = config_manager.set_api_limit(value)
        print(("Thành công: " if ok else "Lỗi: ") + msg)
        return 0 if ok else 1
    s = config_manager.get_config_status()
    y = YaraScanner().status()
    print(f"Keyring backend : {s['backend_type']} ({'khả dụng' if s['backend_available'] else 'KHÔNG khả dụng'})")
    print(f"API key         : {'đã cấu hình (' + str(s['api_key_source']) + ')' if s['api_key_set'] else 'chưa cấu hình'}")
    print(f"Giới hạn tra cứu: {s['api_limit']} mỗi lần quét")
    print(f"Cache           : {'bật' if s['cache_enabled'] else 'tắt'} (hash {s['cache_ttl_file_hours']} giờ, URL {s['cache_ttl_url_hours']} giờ)")
    print(f"YARA            : {len(y['rule_files'])} file luật" if y["available"] else f"YARA            : không khả dụng ({y['reason']})")
    print(f"Thư mục dữ liệu : {s['data_dir']}")
    return 0


def cmd_history(args) -> int:
    db = HistoryDB()
    c = args.history_cmd
    if c == "list":
        for s in db.list_scans(limit=args.n):
            print(f"#{s['id']:<4} {s['scanned_at'][:19]}  {s['risk_score']:>3}  {s['verdict']:<10} {s['file_name']}")
        return 0
    if c == "show":
        res = db.get_scan(args.id)
        if not res:
            print("Không tìm thấy bản ghi.")
            return 1
        color = view.use_color()
        view.render_summary(res, color)
        view.render_hashes(res, color)
        return 0
    if c == "delete":
        print("Đã xoá." if db.delete_scan(args.id) else "Không tìm thấy bản ghi.")
        return 0
    if get_confirmation("Xoá toàn bộ lịch sử quét?", _ask):
        print(f"Đã xoá {db.clear()} bản ghi.")
    return 0


def cmd_cache(args) -> int:
    cache = VTCache()
    if args.cache_cmd == "clear":
        print(f"Đã xoá {cache.clear()} mục.")
        return 0
    st = cache.stats()
    print(f"Mục trong cache : {st['entries']} (hash {st['files']}, URL {st['urls']})")
    print(f"Dung lượng      : {st['size_bytes'] / 1024:.1f} KB")
    print(f"Request hôm nay : {st['usage_today']['requests']}   lượt cache: {st['usage_today']['cache_hits']}")
    print(f"Tệp cache       : {st['db_path']}")
    return 0


def cmd_web(args) -> int:
    try:
        from web.app import run
    except ImportError as e:
        print(f"Thiếu thư viện cho chế độ web ({e}). Chạy: pip install -r requirements.txt", file=sys.stderr)
        return 1
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("Cảnh báo: đang mở dashboard ra ngoài localhost. Ứng dụng KHÔNG có đăng nhập; chỉ làm vậy trong mạng tin cậy.",
              file=sys.stderr)
    print(f"PDFChecker web đang chạy tại http://{args.host}:{args.port}  (Ctrl+C để dừng)")
    run(args.host, args.port, open_browser=not args.no_browser)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = translate_legacy(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("scan", "hash", "links", "metadata", "js", "structure", "embedded"):
            return cmd_analysis(args)
        if args.command == "web":
            return cmd_web(args)
        if args.command == "config":
            return cmd_config(args)
        if args.command == "history":
            return cmd_history(args)
        if args.command == "cache":
            return cmd_cache(args)
    except KeyboardInterrupt:
        print("\nĐã huỷ.", file=sys.stderr)
        return 130
    except BrokenPipeError:  # ví dụ: pdfchecker scan x.pdf | head
        try:
            import os
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except Exception:  # noqa: BLE001
            pass
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
