"""Tính MD5 / SHA-1 / SHA-256 và tra cứu VirusTotal (qua ``VirusTotalClient`` có cache)."""
from __future__ import annotations

import hashlib
import os
import re
from typing import Dict, Optional

from .vt_client import VirusTotalClient, _empty, STATUS_ERROR

CHUNK_SIZE = 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def calculate_file_hashes(file_path: str) -> Dict[str, str]:
    """Băm file theo từng khối (không nạp cả file vào RAM). Khoá: 'MD5', 'SHA-1', 'SHA-256'."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Không tìm thấy file: {file_path}")
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
    except OSError as e:
        raise OSError(f"Lỗi đọc file {file_path}: {e}") from e
    return {"MD5": md5.hexdigest(), "SHA-1": sha1.hexdigest(), "SHA-256": sha256.hexdigest()}


def calculate_bytes_hashes(data: bytes) -> Dict[str, str]:
    """Băm dữ liệu trong bộ nhớ (dùng cho file nhúng đã trích ra)."""
    return {
        "MD5": hashlib.md5(data).hexdigest(),
        "SHA-1": hashlib.sha1(data).hexdigest(),
        "SHA-256": hashlib.sha256(data).hexdigest(),
    }


def check_virustotal(sha256: str, client: Optional[VirusTotalClient] = None) -> dict:
    """Tra cứu một SHA-256 và trả về dict chuẩn hoá (xem ``vt_client._normalize``)."""
    if not _SHA256_RE.match(sha256 or ""):
        return _empty("file", sha256 or "", STATUS_ERROR, "SHA-256 không hợp lệ.")
    client = client or VirusTotalClient.from_config()
    return client.lookup_file(sha256)
