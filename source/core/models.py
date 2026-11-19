"""Các cấu trúc dữ liệu dùng chung giữa core, CLI và Web."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Optional

SEV_HIGH = "high"
SEV_MEDIUM = "medium"
SEV_LOW = "low"
SEV_INFO = "info"

SEVERITY_RANK = {SEV_HIGH: 3, SEV_MEDIUM: 2, SEV_LOW: 1, SEV_INFO: 0}

VERDICT_SAFE = "SAFE"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_MALICIOUS = "MALICIOUS"

VERDICT_LABEL_VI = {
    VERDICT_SAFE: "An toàn",
    VERDICT_SUSPICIOUS: "Nghi ngờ",
    VERDICT_MALICIOUS: "Nguy hiểm cao",
}


@dataclass
class Indicator:
    """Một chỉ báo rủi ro (Indicator of Compromise / hành vi đáng ngờ)."""

    id: str
    category: str
    severity: str
    title: str
    detail: str = ""
    evidence: str = ""
    points: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AnalysisOptions:
    """Tuỳ chọn cho một lần phân tích."""

    check_virustotal: bool = False
    use_cache: bool = True
    vt_lookup_limit: Optional[int] = None  # None -> lấy từ cấu hình (api_limit)
    run_yara: bool = True
    rules_dir: Optional[str] = None
    extract_dir: Optional[str] = None  # nếu đặt: trích file nhúng ra đây (quarantine)
    max_file_mb: int = 100
    operator: Optional[str] = None
    verify_integrity: bool = True  # băm lại sau phân tích để chứng minh file không đổi

    def to_dict(self) -> dict:
        return asdict(self)
