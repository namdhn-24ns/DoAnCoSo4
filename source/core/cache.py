"""Cache kết quả VirusTotal bằng SQLite để không tốn API quota khi quét lại cùng hash/URL.

Đồng thời ghi nhận số request thực tế theo ngày (``vt_usage``) để UI hiển thị mức dùng quota.
Mỗi thao tác mở một kết nối riêng nên an toàn khi dùng từ nhiều thread (CLI batch, FastAPI).
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from datetime import date
from pathlib import Path
from typing import Optional

from .utils import data_dir

DEFAULT_TTL_FILE_H = 24 * 7      # báo cáo hash: 7 ngày
DEFAULT_TTL_URL_H = 24           # báo cáo URL: 1 ngày
DEFAULT_TTL_NOTFOUND_H = 1       # hash chưa có trên VT: chỉ nhớ 1 giờ (có thể được nộp sau)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vt_cache (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    payload TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    ttl_seconds REAL NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS vt_usage (
    day TEXT PRIMARY KEY,
    requests INTEGER NOT NULL DEFAULT 0,
    cache_hits INTEGER NOT NULL DEFAULT 0
);
"""


class VTCache:
    def __init__(self, db_path: Optional[str] = None, ttl_file_h: float = DEFAULT_TTL_FILE_H,
                 ttl_url_h: float = DEFAULT_TTL_URL_H, ttl_notfound_h: float = DEFAULT_TTL_NOTFOUND_H):
        self.db_path = str(db_path or (data_dir() / "vt_cache.db"))
        self.ttl_file_h = ttl_file_h
        self.ttl_url_h = ttl_url_h
        self.ttl_notfound_h = ttl_notfound_h
        self._init()

    # ------------------------------------------------------------ nội bộ
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self) -> None:
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            conn.commit()

    def _ttl_for(self, kind: str, payload: dict) -> float:
        if payload.get("status") == "not_found":
            return self.ttl_notfound_h * 3600
        return (self.ttl_url_h if kind == "url" else self.ttl_file_h) * 3600

    # ------------------------------------------------------------ API
    def get(self, kind: str, key: str) -> Optional[dict]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload, fetched_at, ttl_seconds FROM vt_cache WHERE kind=? AND key=?",
                (kind, key),
            ).fetchone()
            if not row:
                return None
            if time.time() - row["fetched_at"] > row["ttl_seconds"]:
                conn.execute("DELETE FROM vt_cache WHERE kind=? AND key=?", (kind, key))
                conn.commit()
                return None
            payload = json.loads(row["payload"])
            payload["cache_age_seconds"] = int(time.time() - row["fetched_at"])
            return payload

    def set(self, kind: str, key: str, payload: dict) -> None:
        clean = {k: v for k, v in payload.items() if k not in ("cached", "cache_age_seconds")}
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO vt_cache(kind, key, payload, fetched_at, ttl_seconds) "
                "VALUES (?,?,?,?,?)",
                (kind, key, json.dumps(clean, ensure_ascii=False), time.time(),
                 self._ttl_for(kind, clean)),
            )
            conn.commit()

    def record_request(self, n: int = 1) -> None:
        self._bump("requests", n)

    def record_hit(self, n: int = 1) -> None:
        self._bump("cache_hits", n)

    def _bump(self, column: str, n: int) -> None:
        today = date.today().isoformat()
        with closing(self._connect()) as conn:
            conn.execute("INSERT OR IGNORE INTO vt_usage(day) VALUES (?)", (today,))
            conn.execute(f"UPDATE vt_usage SET {column} = {column} + ? WHERE day=?", (n, today))
            conn.commit()

    def usage_today(self) -> dict:
        today = date.today().isoformat()
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT requests, cache_hits FROM vt_usage WHERE day=?", (today,)
            ).fetchone()
        return {"day": today, "requests": row["requests"] if row else 0,
                "cache_hits": row["cache_hits"] if row else 0}

    def stats(self) -> dict:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT kind, COUNT(*) AS n FROM vt_cache GROUP BY kind").fetchall()
        by_kind = {r["kind"]: r["n"] for r in rows}
        size = Path(self.db_path).stat().st_size if Path(self.db_path).exists() else 0
        return {
            "entries": sum(by_kind.values()),
            "files": by_kind.get("file", 0),
            "urls": by_kind.get("url", 0),
            "size_bytes": size,
            "db_path": self.db_path,
            "usage_today": self.usage_today(),
        }

    def purge_expired(self) -> int:
        with closing(self._connect()) as conn:
            cur = conn.execute("DELETE FROM vt_cache WHERE (? - fetched_at) > ttl_seconds", (time.time(),))
            conn.commit()
            return cur.rowcount

    def clear(self, kind: Optional[str] = None) -> int:
        with closing(self._connect()) as conn:
            if kind:
                cur = conn.execute("DELETE FROM vt_cache WHERE kind=?", (kind,))
            else:
                cur = conn.execute("DELETE FROM vt_cache")
            conn.commit()
            return cur.rowcount
