"""Client VirusTotal API v3 dùng chung cho hash, URL và file nhúng.

Đặc điểm
--------
* Cache SQLite (``cache.VTCache``): cùng một hash/URL không tốn thêm quota trong thời hạn TTL.
* Giới hạn lượt tra cứu mỗi lần quét (``api_limit``) cho URL/file nhúng; hash của chính file PDF
  luôn được tra cứu.
* Chuẩn hoá phản hồi thành dict phẳng với trường ``status`` rõ ràng để UI/báo cáo dùng chung.
* Không in ra màn hình; không ném exception ra ngoài (trả ``status`` lỗi).
"""
from __future__ import annotations

import base64
import hashlib
import logging
import time
from datetime import datetime, timezone
from typing import Callable, Optional

import requests

from . import config_manager
from .cache import VTCache

logger = logging.getLogger(__name__)

VT_API = "https://www.virustotal.com/api/v3"
VT_GUI = "https://www.virustotal.com/gui"
REQUEST_TIMEOUT = 30

STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"
STATUS_DISABLED = "disabled"
STATUS_LIMIT = "limit_reached"
STATUS_RATE = "rate_limited"
STATUS_AUTH = "auth_error"
STATUS_PENDING = "pending"
STATUS_ERROR = "error"


def url_id(url: str) -> str:
    """Định danh URL theo quy ước VirusTotal: base64 URL-safe không padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _iso(ts) -> Optional[str]:
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return None


def _empty(kind: str, target: str, status: str, message: str = "") -> dict:
    return {
        "kind": kind, "target": target, "status": status, "message": message,
        "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "total": 0,
        "engines_flagged": [], "permalink": None, "cached": False,
        "threat_label": None, "type": None, "reputation": None, "last_analysis_date": None,
    }


def _normalize(kind: str, target: str, stats: dict, results: dict, attrs: dict, permalink: str) -> dict:
    out = _empty(kind, target, STATUS_OK)
    for k in ("malicious", "suspicious", "harmless", "undetected"):
        out[k] = int(stats.get(k, 0) or 0)
    out["total"] = out["malicious"] + out["suspicious"] + out["harmless"] + out["undetected"]
    flagged = [
        {"engine": name, "category": r.get("category"), "result": r.get("result")}
        for name, r in (results or {}).items()
        if r.get("category") in ("malicious", "suspicious")
    ]
    flagged.sort(key=lambda e: (e["category"] != "malicious", e["engine"]))
    out["engines_flagged"] = flagged[:15]
    out["permalink"] = permalink
    out["reputation"] = attrs.get("reputation")
    out["type"] = attrs.get("type_description")
    pop = attrs.get("popular_threat_classification") or {}
    out["threat_label"] = pop.get("suggested_threat_label")
    out["last_analysis_date"] = _iso(attrs.get("last_analysis_date"))
    return out


class VirusTotalClient:
    def __init__(self, api_key: Optional[str] = None, api_limit: Optional[int] = None,
                 cache: Optional[VTCache] = None, use_cache: bool = True,
                 session: Optional[requests.Session] = None, timeout: int = REQUEST_TIMEOUT,
                 poll_attempts: int = 3, poll_delay: float = 3.0,
                 sleep: Callable[[float], None] = time.sleep):
        self.api_key = api_key
        self.api_limit = api_limit if api_limit is not None else config_manager.DEFAULT_API_LIMIT
        self.cache = cache if use_cache else None
        self.session = session or requests.Session()
        self.timeout = timeout
        self.poll_attempts = poll_attempts
        self.poll_delay = poll_delay
        self._sleep = sleep
        self.lookups_made = 0      # số tra cứu thực sự gọi mạng (tính vào giới hạn)
        self.requests_made = 0     # số HTTP request thực tế
        self.cache_hits = 0

    # ------------------------------------------------------------ khởi tạo
    @classmethod
    def from_config(cls, use_cache: bool = True, api_limit: Optional[int] = None, **kw) -> "VirusTotalClient":
        """Dựng client từ keyring/biến môi trường + settings.json."""
        try:
            ok, key = config_manager.get_api_key()
        except config_manager.ConfigError:
            ok, key = False, ""
        settings = config_manager.load_settings()
        use_cache = use_cache and settings["cache_enabled"]
        cache = VTCache(ttl_file_h=settings["cache_ttl_file_hours"],
                        ttl_url_h=settings["cache_ttl_url_hours"]) if use_cache else None
        return cls(api_key=key if ok else None,
                   api_limit=api_limit if api_limit is not None else settings["api_limit"],
                   cache=cache, use_cache=use_cache, **kw)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    @property
    def remaining(self) -> int:
        return max(0, self.api_limit - self.lookups_made)

    def counters(self) -> dict:
        return {"lookups": self.lookups_made, "requests": self.requests_made,
                "cache_hits": self.cache_hits, "limit": self.api_limit}

    # ------------------------------------------------------------ HTTP
    def _request(self, method: str, path: str, **kw) -> requests.Response:
        headers = {"x-apikey": self.api_key or "", "accept": "application/json"}
        resp = self.session.request(method, f"{VT_API}{path}", headers=headers,
                                    timeout=self.timeout, verify=True, **kw)
        self.requests_made += 1
        if self.cache:
            self.cache.record_request()
        return resp

    @staticmethod
    def _map_http_error(kind: str, target: str, resp: requests.Response) -> dict:
        code = resp.status_code
        if code == 404:
            return _empty(kind, target, STATUS_NOT_FOUND, "Chưa có trong cơ sở dữ liệu VirusTotal.")
        if code in (401, 403):
            return _empty(kind, target, STATUS_AUTH, "API key không hợp lệ hoặc không đủ quyền.")
        if code == 429:
            return _empty(kind, target, STATUS_RATE, "Vượt giới hạn tốc độ / quota của VirusTotal.")
        return _empty(kind, target, STATUS_ERROR, f"VirusTotal trả về HTTP {code}.")

    def _from_cache(self, kind: str, key: str) -> Optional[dict]:
        if not self.cache:
            return None
        hit = self.cache.get(kind, key)
        if hit is None:
            return None
        hit["cached"] = True
        self.cache_hits += 1
        self.cache.record_hit()
        return hit

    def _gate(self, kind: str, target: str, limited: bool) -> Optional[dict]:
        if not self.enabled:
            return _empty(kind, target, STATUS_DISABLED, "Chưa cấu hình VirusTotal API key.")
        if limited and self.lookups_made >= self.api_limit:
            return _empty(kind, target, STATUS_LIMIT,
                          f"Đã đạt giới hạn {self.api_limit} lượt tra cứu cho lần quét này.")
        return None

    # ------------------------------------------------------------ tra cứu hash
    def lookup_file(self, sha256: str, limited: bool = False) -> dict:
        sha256 = sha256.lower()
        cached = self._from_cache("file", sha256)
        if cached:
            return cached
        blocked = self._gate("file", sha256, limited)
        if blocked:
            return blocked
        self.lookups_made += 1
        try:
            resp = self._request("GET", f"/files/{sha256}")
            if resp.status_code != 200:
                result = self._map_http_error("file", sha256, resp)
            else:
                attrs = resp.json().get("data", {}).get("attributes", {})
                result = _normalize("file", sha256, attrs.get("last_analysis_stats", {}),
                                    attrs.get("last_analysis_results", {}), attrs,
                                    f"{VT_GUI}/file/{sha256}")
        except requests.exceptions.Timeout:
            return _empty("file", sha256, STATUS_ERROR, "Hết thời gian chờ VirusTotal.")
        except requests.exceptions.RequestException as e:
            return _empty("file", sha256, STATUS_ERROR, f"Lỗi mạng: {type(e).__name__}")
        except (ValueError, KeyError, AttributeError):
            return _empty("file", sha256, STATUS_ERROR, "Phản hồi VirusTotal không hợp lệ.")
        if self.cache and result["status"] in (STATUS_OK, STATUS_NOT_FOUND):
            self.cache.set("file", sha256, result)
        return result

    # ------------------------------------------------------------ tra cứu URL
    def lookup_url(self, url: str) -> dict:
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        cached = self._from_cache("url", key)
        if cached:
            cached["target"] = url
            return cached
        blocked = self._gate("url", url, True)
        if blocked:
            return blocked
        self.lookups_made += 1
        uid = url_id(url)
        permalink = f"{VT_GUI}/url/{uid}"
        try:
            resp = self._request("GET", f"/urls/{uid}")
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                result = _normalize("url", url, attrs.get("last_analysis_stats", {}),
                                    attrs.get("last_analysis_results", {}), attrs, permalink)
            elif resp.status_code == 404:
                result = self._submit_and_poll(url, permalink)
            else:
                result = self._map_http_error("url", url, resp)
        except requests.exceptions.Timeout:
            return _empty("url", url, STATUS_ERROR, "Hết thời gian chờ VirusTotal.")
        except requests.exceptions.RequestException as e:
            return _empty("url", url, STATUS_ERROR, f"Lỗi mạng: {type(e).__name__}")
        except (ValueError, KeyError, AttributeError):
            return _empty("url", url, STATUS_ERROR, "Phản hồi VirusTotal không hợp lệ.")
        if self.cache and result["status"] == STATUS_OK:
            self.cache.set("url", key, result)
        return result

    def _submit_and_poll(self, url: str, permalink: str) -> dict:
        resp = self._request("POST", "/urls", data={"url": url})
        if resp.status_code != 200:
            return self._map_http_error("url", url, resp)
        analysis_id = resp.json()["data"]["id"]
        for attempt in range(self.poll_attempts):
            self._sleep(self.poll_delay)
            r = self._request("GET", f"/analyses/{analysis_id}")
            if r.status_code != 200:
                return self._map_http_error("url", url, r)
            attrs = r.json().get("data", {}).get("attributes", {})
            if attrs.get("status") == "completed":
                return _normalize("url", url, attrs.get("stats", {}), attrs.get("results", {}),
                                  attrs, permalink)
        return _empty("url", url, STATUS_PENDING,
                      "VirusTotal đã nhận URL nhưng phân tích chưa xong; hãy quét lại sau ít phút.")

    # ------------------------------------------------------------ kiểm tra key
    def verify_key(self) -> dict:
        """Kiểm tra API key còn hiệu lực bằng cách đọc thông tin tài khoản (tính 1 request)."""
        if not self.enabled:
            return {"valid": False, "status": STATUS_DISABLED, "message": "Chưa có API key."}
        try:
            resp = self._request("GET", f"/users/{self.api_key}")
        except requests.exceptions.RequestException as e:
            return {"valid": False, "status": STATUS_ERROR, "message": f"Lỗi mạng: {type(e).__name__}"}
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            quotas = attrs.get("quotas", {})
            def _q(name):
                q = quotas.get(name, {})
                return {"allowed": (q.get("allowed") or 0), "used": (q.get("used") or 0)}
            return {"valid": True, "status": STATUS_OK, "message": "API key hợp lệ.",
                    "user": attrs.get("user") or attrs.get("name"),
                    "daily": _q("api_requests_daily"), "monthly": _q("api_requests_monthly"),
                    "hourly": _q("api_requests_hourly")}
        mapped = self._map_http_error("user", "", resp)
        return {"valid": False, "status": mapped["status"], "message": mapped["message"]}
