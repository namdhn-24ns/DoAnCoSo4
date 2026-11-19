"""Quét bằng luật YARA (thư mục ``rules/``). ``yara-python`` là phụ thuộc tuỳ chọn.

Nếu chưa cài ``yara-python`` hoặc thư mục luật rỗng, ``available`` là False và mọi hàm quét
trả về danh sách rỗng; trạng thái được báo qua ``status()`` để UI hiển thị lý do.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import List, Optional

try:  # pragma: no cover - phụ thuộc môi trường
    import yara  # type: ignore
except Exception:  # noqa: BLE001
    yara = None

from .utils import data_dir

logger = logging.getLogger(__name__)

MAX_STRINGS_PER_MATCH = 5


def default_rules_dir() -> Path:
    env = os.environ.get("PDFCHECKER_RULES")
    if env:
        return Path(env).expanduser()
    project = Path(__file__).resolve().parents[2] / "rules"
    if project.is_dir():
        return project
    return data_dir() / "rules"


class YaraScanner:
    def __init__(self, rules_dir: Optional[str] = None):
        self.rules_dir = Path(rules_dir) if rules_dir else default_rules_dir()
        self.available = False
        self.rule_files: List[str] = []
        self.errors: List[str] = []
        self._compiled: list = []
        self.reason = ""
        self._load()

    def _load(self) -> None:
        if yara is None:
            self.reason = "Chưa cài yara-python (pip install yara-python)."
            return
        if not self.rules_dir.is_dir():
            self.reason = f"Không tìm thấy thư mục luật: {self.rules_dir}"
            return
        for path in sorted(self.rules_dir.glob("*.y*r*")):
            if path.suffix.lower() not in (".yar", ".yara"):
                continue
            try:
                # Đọc bằng Python rồi biên dịch từ chuỗi: yara.compile(filepath=...) trên Windows mở
                # file bằng API ANSI nên lỗi "(2, 'No such file or directory')" khi đường dẫn có
                # ký tự không phải ASCII (ví dụ thư mục người dùng hoặc dự án có dấu tiếng Việt).
                source = path.read_text(encoding="utf-8")
                self._compiled.append(yara.compile(sources={path.stem: source}))
                self.rule_files.append(path.name)
            except Exception as e:  # noqa: BLE001
                self.errors.append(f"{path.name}: {e}")
        self.available = bool(self._compiled)
        if not self.available and not self.reason:
            self.reason = "Không biên dịch được luật nào trong thư mục rules/."

    def status(self) -> dict:
        return {"available": self.available, "rules_dir": str(self.rules_dir),
                "rule_files": self.rule_files, "errors": self.errors,
                "reason": self.reason, "engine": f"yara-python {yara.__version__}" if yara else None}

    @staticmethod
    def _strings(match) -> List[dict]:
        out: List[dict] = []
        for s in match.strings:
            if hasattr(s, "identifier"):  # yara-python >= 4.3
                for inst in s.instances[:2]:
                    out.append({"id": s.identifier, "offset": inst.offset,
                                "data": bytes(inst.matched_data)[:60].decode("latin-1")})
            else:  # định dạng tuple cũ
                offset, ident, data = s
                out.append({"id": ident, "offset": offset, "data": bytes(data)[:60].decode("latin-1")})
            if len(out) >= MAX_STRINGS_PER_MATCH:
                break
        return out[:MAX_STRINGS_PER_MATCH]

    def scan_bytes(self, data: bytes, label: str = "file") -> List[dict]:
        if not self.available or not data:
            return []
        results = []
        for rules in self._compiled:
            try:
                for m in rules.match(data=data, timeout=30):
                    meta = dict(m.meta or {})
                    results.append({
                        "rule": m.rule, "namespace": m.namespace, "tags": list(m.tags),
                        "severity": str(meta.get("severity", "medium")).lower(),
                        "description": meta.get("description", ""),
                        "reference": meta.get("reference", ""),
                        "scanned": [label], "strings": self._strings(m),
                    })
            except Exception as e:  # noqa: BLE001
                logger.debug("YARA lỗi khi quét %s: %s", label, e)
        return results

    def scan_targets(self, targets: dict) -> List[dict]:
        """Quét nhiều đích ({nhãn: bytes}) và gộp kết quả theo tên luật."""
        merged: dict = {}
        for label, data in targets.items():
            for hit in self.scan_bytes(data, label):
                cur = merged.get(hit["rule"])
                if cur is None:
                    merged[hit["rule"]] = hit
                else:
                    for lb in hit["scanned"]:
                        if lb not in cur["scanned"]:
                            cur["scanned"].append(lb)
        order = {"high": 0, "medium": 1, "low": 2}
        return sorted(merged.values(), key=lambda h: (order.get(h["severity"], 3), h["rule"]))
