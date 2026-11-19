"""Quản lý VirusTotal API key (system keyring) và các cài đặt không nhạy cảm.

* API key: lưu trong Windows Credential Manager / macOS Keychain / Secret Service. Tuyệt đối
  không có phương án lưu plaintext. Với môi trường headless (CI, Docker) chỉ cho phép ĐỌC key
  từ biến môi trường ``VT_API_KEY``.
* Cài đặt khác (giới hạn API, bật/tắt cache, TTL): ``settings.json`` trong thư mục dữ liệu.

Module này không in ra màn hình; lỗi được trả về qua giá trị trả về hoặc exception.
"""
from __future__ import annotations

import json
import os
import re
import sys
from typing import Tuple

import keyring
import keyring.errors
from keyring.backends import fail

from .utils import data_dir, mask_secret

SERVICE_NAME = "PDFChecker"
ACCOUNT_NAME = "VirusTotalAPI"
API_LIMIT_KEY = "APILimit"  # khoá cũ trong keyring (chỉ đọc để di trú)
DEFAULT_API_LIMIT = 10
MAX_API_LIMIT = 10000
API_KEY_LENGTH = 64
API_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
ENV_API_KEY = "VT_API_KEY"

DEFAULT_SETTINGS = {
    "api_limit": DEFAULT_API_LIMIT,
    "cache_enabled": True,
    "cache_ttl_file_hours": 24 * 7,
    "cache_ttl_url_hours": 24,
}

_backend_verified = None
_platform_message = None


class ConfigError(Exception):
    pass


class KeyringError(ConfigError):
    pass


def _platform_hint() -> str:
    global _platform_message
    if _platform_message is None:
        _platform_message = {
            "win32": "Hãy đảm bảo Windows Credential Manager truy cập được",
            "darwin": "Hãy đảm bảo Keychain Access truy cập được",
        }.get(sys.platform, "Hãy cài và chạy một keyring service (GNOME Keyring, KWallet)")
    return _platform_message


def _verify_secure_backend() -> bool:
    global _backend_verified
    if _backend_verified is not None:
        return _backend_verified
    try:
        _backend_verified = not isinstance(keyring.get_keyring(), fail.Keyring)
    except Exception:
        _backend_verified = False
    return _backend_verified


def reset_backend_cache() -> None:
    global _backend_verified, _platform_message
    _backend_verified = None
    _platform_message = None


def _validate_api_key(api_key: str) -> bool:
    return bool(api_key and len(api_key) == API_KEY_LENGTH and API_KEY_PATTERN.match(api_key))


# ---------------------------------------------------------------- API key
def get_api_key() -> Tuple[bool, str]:
    """Trả về ``(True, key)`` hoặc ``(False, lý do)``. Ưu tiên keyring, sau đó biến môi trường."""
    if _verify_secure_backend():
        try:
            key = keyring.get_password(SERVICE_NAME, ACCOUNT_NAME)
            if key:
                return True, key
        except keyring.errors.KeyringError as e:
            raise KeyringError(f"Lỗi truy cập keyring: {e}. {_platform_hint()}")
        except Exception as e:  # pragma: no cover
            raise ConfigError(f"Lỗi không xác định khi đọc API key: {e}")
    env = os.environ.get(ENV_API_KEY, "").strip()
    if _validate_api_key(env):
        return True, env
    if not _verify_secure_backend():
        raise KeyringError("Không có keyring backend an toàn và chưa đặt biến môi trường VT_API_KEY")
    return False, "Chưa đặt API key."


def has_api_key() -> bool:
    try:
        return get_api_key()[0]
    except ConfigError:
        return False


def set_api_key_secure(api_key: str) -> Tuple[bool, str]:
    if not _verify_secure_backend():
        return False, "Không có keyring backend an toàn (không cho phép lưu plaintext)"
    if not api_key or not isinstance(api_key, str):
        return False, "API key không hợp lệ"
    api_key = api_key.strip()
    if not _validate_api_key(api_key):
        return False, "Sai định dạng VirusTotal API key: cần đúng 64 ký tự hex."
    try:
        keyring.set_password(SERVICE_NAME, ACCOUNT_NAME, api_key)
        return True, "Đã lưu API key an toàn vào keyring của hệ điều hành."
    except keyring.errors.KeyringError as e:
        return False, f"Lỗi truy cập keyring: {e}. {_platform_hint()}"
    except Exception as e:  # pragma: no cover
        return False, f"Lỗi không xác định khi lưu API key: {e}"


def remove_api_key() -> Tuple[bool, str]:
    if not _verify_secure_backend():
        return False, "Không có keyring backend an toàn"
    try:
        if not keyring.get_password(SERVICE_NAME, ACCOUNT_NAME):
            return False, "Chưa có API key nào được lưu."
        keyring.delete_password(SERVICE_NAME, ACCOUNT_NAME)
        return True, "Đã xoá API key khỏi keyring."
    except keyring.errors.KeyringError as e:
        return False, f"Lỗi truy cập keyring: {e}. {_platform_hint()}"
    except Exception as e:  # pragma: no cover
        return False, f"Lỗi không xác định khi xoá API key: {e}"


def get_masked_api_key() -> str:
    ok, key = get_api_key()
    return mask_secret(key) if ok else ""


# ---------------------------------------------------------------- cài đặt JSON
def _settings_path():
    return data_dir() / "settings.json"


def load_settings() -> dict:
    settings = dict(DEFAULT_SETTINGS)
    try:
        with open(_settings_path(), "r", encoding="utf-8") as f:
            stored = json.load(f)
        for k in DEFAULT_SETTINGS:
            if k in stored:
                settings[k] = stored[k]
    except FileNotFoundError:
        # Di trú giá trị api_limit cũ từ keyring (phiên bản 1.x)
        try:
            if _verify_secure_backend():
                legacy = keyring.get_password(SERVICE_NAME, API_LIMIT_KEY)
                if legacy and legacy.isdigit():
                    settings["api_limit"] = int(legacy)
        except Exception:
            pass
    except (OSError, ValueError):
        pass
    return settings


def save_settings(updates: dict) -> Tuple[bool, str]:
    current = load_settings()
    for k, v in updates.items():
        if k not in DEFAULT_SETTINGS or v is None:
            continue
        default = DEFAULT_SETTINGS[k]
        if isinstance(default, bool):
            current[k] = bool(v)
        elif k == "api_limit":
            if isinstance(v, bool) or not isinstance(v, int):
                return False, "Giới hạn API phải là số nguyên."
            if not 1 <= v <= MAX_API_LIMIT:
                return False, f"Giới hạn API phải nằm trong khoảng 1 đến {MAX_API_LIMIT}."
            current[k] = v
        else:
            try:
                hours = float(v)
            except (TypeError, ValueError):
                return False, f"Giá trị '{k}' phải là số."
            if not 0 < hours <= 24 * 365:
                return False, f"'{k}' phải trong khoảng (0, 8760] giờ."
            current[k] = hours
    try:
        with open(_settings_path(), "w", encoding="utf-8") as f:
            json.dump(current, f, indent=2)
        return True, "Đã lưu cài đặt."
    except OSError as e:
        return False, f"Không ghi được cài đặt: {e}"


def get_api_limit() -> Tuple[bool, int]:
    return True, int(load_settings()["api_limit"])


def set_api_limit(limit: int) -> Tuple[bool, str]:
    ok, msg = save_settings({"api_limit": limit})
    return (True, f"Đã đặt giới hạn lượt tra cứu VirusTotal là {limit}.") if ok else (False, msg)


def get_config_status() -> dict:
    backend_ok = _verify_secure_backend()
    try:
        key_set = get_api_key()[0]
    except ConfigError:
        key_set = False
    s = load_settings()
    return {
        "backend_available": backend_ok,
        "backend_type": type(keyring.get_keyring()).__name__ if backend_ok else "None",
        "api_key_set": key_set,
        "api_key_source": ("keyring" if backend_ok and _keyring_has_key() else
                           ("env" if key_set else None)),
        "api_limit": s["api_limit"],
        "cache_enabled": s["cache_enabled"],
        "cache_ttl_file_hours": s["cache_ttl_file_hours"],
        "cache_ttl_url_hours": s["cache_ttl_url_hours"],
        "data_dir": str(data_dir()),
    }


def _keyring_has_key() -> bool:
    try:
        return bool(keyring.get_password(SERVICE_NAME, ACCOUNT_NAME))
    except Exception:
        return False
