"""Trích xuất URL trong PDF, gắn cờ bất thường, defang và tra cứu VirusTotal.

Nguồn URL: (1) chú thích Link, (2) mọi action ``/URI`` (kể cả OpenAction/Widget), (3) văn bản
hiển thị trên trang. Mỗi URL kèm danh sách cờ rủi ro (rút gọn, IP, đuôi thực thi, punycode...).
"""
from __future__ import annotations

import ipaddress
import logging
import re
from typing import Dict, List, Optional
from urllib.parse import urlparse

from ._compat import fitz
from .vt_client import STATUS_OK

logger = logging.getLogger(__name__)

MAX_PAGES_TEXT_SCAN = 200
MAX_LINKS = 1000
_URL_IN_TEXT = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\)\]]+")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "lnkd.in", "s.id", "bl.ink"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work", "country"}
EXEC_EXT = re.compile(r"(?i)\.(exe|scr|bat|cmd|ps1|vbs|js|jse|hta|msi|jar|lnk|dll|docm|xlsm)(?:$|[?#])")
SAFE_SCHEMES = {"mailto", "tel"}


# ---------------------------------------------------------------- defang
def remove_protocol(url: str) -> str:
    return url.split("://", 1)[1] if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url) else url


def defang_url(url: str) -> str:
    """hxxps://example[.]com/path - an toàn để dán vào báo cáo/email mà không bị bấm nhầm."""
    out = re.sub(r"(?i)^http", "hxxp", url, count=1)
    out = re.sub(r"(?i)^ftp://", "fxp://", out, count=1)
    out = re.sub(r"(?i)^file://", "fxle://", out, count=1)
    scheme_split = out.split("://", 1)
    if len(scheme_split) == 2:
        host, sep, rest = scheme_split[1].partition("/")
        host = host.replace(".", "[.]").replace("@", "[@]")
        return f"{scheme_split[0]}://{host}{sep}{rest}"
    return out.replace(".", "[.]").replace("@", "[@]")


# ---------------------------------------------------------------- gắn cờ
def classify_url(url: str) -> Dict[str, object]:
    flags: List[str] = []
    domain = ""
    risk = "info"
    try:
        parsed = urlparse(url if "://" in url or ":" in url.split("/")[0] else "http://" + url)
    except ValueError:
        return {"domain": "", "flags": ["URL sai định dạng"], "risk": "low"}
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    domain = host
    order = {"info": 0, "low": 1, "medium": 2, "high": 3}

    def flag(text: str, level: str) -> None:
        nonlocal risk
        flags.append(text)
        if order[level] > order[risk]:
            risk = level

    if scheme in SAFE_SCHEMES:
        return {"domain": parsed.path, "flags": [], "risk": "info"}
    if scheme in ("javascript", "data", "vbscript"):
        flag(f"Scheme nguy hiểm ({scheme}:)", "high")
    if scheme == "file":
        flag("Truy cập file cục bộ/UNC (có thể rò rỉ NTLM)", "high")
    if scheme == "http":
        flag("Không mã hoá (HTTP)", "low")
    if host:
        try:
            ipaddress.ip_address(host)
            flag("Host là địa chỉ IP", "medium")
        except ValueError:
            pass
        if host in SHORTENERS:
            flag("Dịch vụ rút gọn URL", "medium")
        if "xn--" in host:
            flag("Tên miền punycode (nguy cơ giả mạo ký tự)", "medium")
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            flag(f"TLD thường bị lạm dụng (.{tld})", "low")
        if host.count(".") >= 4:
            flag("Quá nhiều cấp subdomain", "low")
    if parsed.username or "@" in (parsed.netloc or ""):
        flag("Chứa thông tin đăng nhập/@ trong URL (kỹ thuật che đích thật)", "medium")
    if EXEC_EXT.search(parsed.path or "") or EXEC_EXT.search(url):
        flag("Trỏ tới file thực thi/script/macro", "high")
    if len(url) > 300:
        flag("URL rất dài", "low")
    return {"domain": domain, "flags": flags, "risk": risk}


# ---------------------------------------------------------------- trích xuất
def extract_links(pdf_path: Optional[str] = None, doc=None) -> List[dict]:
    """Trả về danh sách link duy nhất (giữ thứ tự xuất hiện) kèm nguồn và trang."""
    own = False
    if doc is None and pdf_path:
        try:
            doc = fitz.open(pdf_path)
            own = True
        except Exception as e:  # noqa: BLE001
            logger.error("Không mở được PDF để trích link: %s", e)
            return []
    if doc is None:
        return []
    found: Dict[str, dict] = {}

    def add(url: str, source: str, page: Optional[int]) -> None:
        url = (url or "").strip()
        if not url or len(found) >= MAX_LINKS:
            return
        entry = found.setdefault(url, {"url": url, "sources": [], "pages": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if page and page not in entry["pages"]:
            entry["pages"].append(page)

    try:
        for index, page in enumerate(doc):
            try:
                for link in page.get_links():
                    if link.get("kind") == fitz.LINK_URI and link.get("uri"):
                        add(link["uri"], "Link annotation", index + 1)
            except Exception as e:  # noqa: BLE001
                logger.debug("Lỗi get_links trang %s: %s", index + 1, e)
        for xref in range(1, doc.xref_length()):
            try:
                if "URI" in doc.xref_get_keys(xref):
                    kind, value = doc.xref_get_key(xref, "URI")
                    if kind == "string":
                        add(value, "Action /URI", None)
            except Exception:  # noqa: BLE001
                continue
        for index, page in enumerate(doc):
            if index >= MAX_PAGES_TEXT_SCAN:
                break
            try:
                for m in _URL_IN_TEXT.finditer(page.get_text() or ""):
                    add(m.group(0).rstrip(".,;:"), "Văn bản hiển thị", index + 1)
            except Exception:  # noqa: BLE001
                continue
    finally:
        if own:
            doc.close()
    return list(found.values())


def analyze_links(doc, vt_client=None, check_vt: bool = False, extra_urls: Optional[List[str]] = None) -> dict:
    """Trích link, gắn cờ và (tuỳ chọn) tra VirusTotal theo thứ tự ưu tiên link đáng ngờ trước."""
    links = extract_links(doc=doc)
    known = {l["url"] for l in links}
    for u in extra_urls or []:  # URL lộ ra từ JavaScript đã giải mã
        if u not in known:
            links.append({"url": u, "sources": ["JavaScript (đã giải mã)"], "pages": []})
            known.add(u)
    order = {"high": 3, "medium": 2, "low": 1, "info": 0}
    for l in links:
        meta = classify_url(l["url"])
        l.update({"domain": meta["domain"], "flags": meta["flags"], "risk": meta["risk"],
                  "defanged": defang_url(l["url"]), "vt": None})
    vt_checked = 0
    vt_skipped = 0
    if check_vt and vt_client is not None and getattr(vt_client, "enabled", False):
        for l in sorted(links, key=lambda x: -order[x["risk"]]):
            if l["url"].lower().startswith(("mailto:", "tel:")):
                continue
            result = vt_client.lookup_url(l["url"])
            l["vt"] = result
            if result["status"] == STATUS_OK:
                vt_checked += 1
                if result["malicious"] >= 1:
                    l["risk"] = "high"
                    l["flags"].append(f"VirusTotal: {result['malicious']} engine báo độc hại")
                elif result["suspicious"] >= 1 and order[l["risk"]] < 2:
                    l["risk"] = "medium"
                    l["flags"].append(f"VirusTotal: {result['suspicious']} engine nghi ngờ")
            elif result["status"] == "limit_reached":
                vt_skipped += 1
    domains = sorted({l["domain"] for l in links if l["domain"]})
    return {
        "count": len(links),
        "links": links,
        "domains": domains,
        "flagged_count": sum(1 for l in links if l["flags"]),
        "vt_checked": vt_checked,
        "vt_skipped": vt_skipped,
    }
