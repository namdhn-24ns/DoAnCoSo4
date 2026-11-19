"""Lịch sử quét (Scan History) lưu trong SQLite để xem lại bất cứ lúc nào.

Toàn bộ kết quả được nén (zlib JSON) trong cột ``result_blob``; các cột tóm tắt phục vụ
sidebar và thống kê nên không cần giải nén khi liệt kê.
"""
from __future__ import annotations

import json
import sqlite3
import zlib
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .utils import data_dir

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT,
    sha256 TEXT,
    size INTEGER,
    risk_score INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL DEFAULT 'SAFE',
    indicator_count INTEGER NOT NULL DEFAULT 0,
    result_blob BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256);
"""

_SUMMARY_COLS = ("id, scanned_at, file_name, file_path, sha256, size, risk_score, verdict, "
                 "indicator_count")


class HistoryDB:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = str(db_path or (data_dir() / "history.db"))
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------ ghi
    def add_scan(self, result: dict) -> int:
        risk = result.get("risk") or {}
        file_info = result.get("file") or {}
        hashes = result.get("hashes") or {}
        blob = zlib.compress(json.dumps(result, ensure_ascii=False).encode("utf-8"), 6)
        with closing(self._connect()) as conn:
            cur = conn.execute(
                "INSERT INTO scans(scanned_at, file_name, file_path, sha256, size, risk_score, "
                "verdict, indicator_count, result_blob) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    result.get("scanned_at") or datetime.now(timezone.utc).isoformat(),
                    file_info.get("name") or "(không tên)",
                    file_info.get("path"),
                    hashes.get("SHA-256"),
                    file_info.get("size"),
                    int(risk.get("score", 0)),
                    risk.get("verdict", "SAFE"),
                    len(risk.get("indicators", [])),
                    blob,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    # ------------------------------------------------------------ đọc
    def list_scans(self, limit: int = 100, offset: int = 0, query: Optional[str] = None) -> List[dict]:
        sql = f"SELECT {_SUMMARY_COLS} FROM scans"
        params: list = []
        if query:
            sql += " WHERE file_name LIKE ? OR sha256 LIKE ?"
            params += [f"%{query}%", f"%{query}%"]
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with closing(self._connect()) as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def get_scan(self, scan_id: int) -> Optional[dict]:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        result = json.loads(zlib.decompress(row["result_blob"]).decode("utf-8"))
        result["scan_id"] = row["id"]
        return result

    def stats(self) -> dict:
        with closing(self._connect()) as conn:
            total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            rows = conn.execute("SELECT verdict, COUNT(*) AS n FROM scans GROUP BY verdict").fetchall()
            avg = conn.execute("SELECT AVG(risk_score) FROM scans").fetchone()[0]
        by_verdict = {r["verdict"]: r["n"] for r in rows}
        return {
            "total": total,
            "safe": by_verdict.get("SAFE", 0),
            "suspicious": by_verdict.get("SUSPICIOUS", 0),
            "malicious": by_verdict.get("MALICIOUS", 0),
            "average_score": round(avg or 0, 1),
        }

    # ------------------------------------------------------------ xoá
    def delete_scan(self, scan_id: int) -> bool:
        with closing(self._connect()) as conn:
            cur = conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0

    def clear(self) -> int:
        with closing(self._connect()) as conn:
            cur = conn.execute("DELETE FROM scans")
            conn.commit()
            return cur.rowcount
