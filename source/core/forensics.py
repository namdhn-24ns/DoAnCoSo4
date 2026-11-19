"""Bảo toàn tính toàn vẹn chứng cứ số (Digital Forensics).

``TimestampGuard`` ghi lại ``os.stat`` của file nghi ngờ trước khi phân tích và khôi phục
``os.utime`` (độ chính xác nano-giây) sau khi phân tích, rồi đối chiếu kích thước,
mtime và SHA-256 để chứng minh file không bị thay đổi trong quá trình xử lý.

Lưu ý trung thực về giới hạn: ``ctime`` (Unix: thời điểm đổi metadata, Windows: thời điểm
tạo file) do hệ điều hành quản lý, không thể đặt lại bằng ``os.utime``. Trường
``ctime_note`` trong báo cáo nêu rõ điều này.
"""
from __future__ import annotations

import hashlib
import logging
import os
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

_CHUNK = 1024 * 1024


def _iso_ns(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).isoformat(timespec="microseconds")


def snapshot(stat: os.stat_result) -> dict:
    """Chuyển os.stat_result thành dict thân thiện (UTC ISO-8601 + giá trị ns)."""
    created_ns = getattr(stat, "st_birthtime_ns", None)
    if created_ns is None and hasattr(stat, "st_birthtime"):
        created_ns = int(stat.st_birthtime * 1e9)
    if created_ns is None:
        created_ns = stat.st_ctime_ns
    return {
        "size": stat.st_size,
        "atime": _iso_ns(stat.st_atime_ns),
        "mtime": _iso_ns(stat.st_mtime_ns),
        "ctime_or_created": _iso_ns(created_ns),
        "atime_ns": stat.st_atime_ns,
        "mtime_ns": stat.st_mtime_ns,
    }


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


class TimestampGuard:
    """Context manager bảo toàn dấu vết thời gian của file.

    Cách dùng::

        with TimestampGuard(path) as guard:
            ...phân tích...
            guard.expect_sha256(hashes["SHA-256"])
        report = guard.report()
    """

    def __init__(self, path: str, verify_hash: bool = True):
        self.path = str(path)
        self.verify_hash = verify_hash
        self._before: Optional[os.stat_result] = None
        self._after: Optional[os.stat_result] = None
        self._expected_sha: Optional[str] = None
        self._sha_after: Optional[str] = None
        self._restored = False
        self._restore_error: Optional[str] = None

    def expect_sha256(self, sha256: str) -> None:
        """Đăng ký SHA-256 đã tính lúc đầu để đối chiếu khi kết thúc."""
        self._expected_sha = sha256.lower()

    def __enter__(self) -> "TimestampGuard":
        self._before = os.stat(self.path)
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        # Băm lại TRƯỚC khi khôi phục: việc đọc file làm thay đổi atime.
        if self.verify_hash and self._expected_sha:
            try:
                self._sha_after = sha256_file(self.path)
            except OSError as e:  # pragma: no cover
                logger.warning("Không băm lại được %s: %s", self.path, e)
        try:
            os.utime(self.path, ns=(self._before.st_atime_ns, self._before.st_mtime_ns))
            self._restored = True
        except OSError as e:
            self._restore_error = str(e)
            logger.warning("Không khôi phục được timestamp của %s: %s", self.path, e)
        try:
            self._after = os.stat(self.path)
        except OSError:  # pragma: no cover
            self._after = None
        return False  # không nuốt ngoại lệ

    def report(self) -> dict:
        b, a = self._before, self._after
        hash_checked = bool(self._expected_sha and self._sha_after)
        hash_unchanged = (self._expected_sha == self._sha_after) if hash_checked else None
        mtime_ok = bool(b and a and b.st_mtime_ns == a.st_mtime_ns)
        atime_ok = bool(b and a and b.st_atime_ns == a.st_atime_ns)
        size_ok = bool(b and a and b.st_size == a.st_size)
        return {
            "method": "os.stat + os.utime (ns)",
            "restored": self._restored,
            "restore_error": self._restore_error,
            "mtime_unchanged": mtime_ok,
            "atime_restored": atime_ok,
            "size_unchanged": size_ok,
            "hash_checked": hash_checked,
            "hash_unchanged": hash_unchanged,
            "integrity_ok": bool(mtime_ok and size_ok and hash_unchanged is not False),
            "before": snapshot(b) if b else None,
            "after": snapshot(a) if a else None,
            "ctime_note": (
                "ctime (thời điểm tạo trên Windows / đổi metadata trên Unix) do hệ điều hành "
                "quản lý nên không thể khôi phục bằng os.utime; mtime và atime đã được khôi phục."
            ),
        }
