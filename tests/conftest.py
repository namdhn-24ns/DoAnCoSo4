import os
import sys
import warnings
from pathlib import Path

import pytest

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "source"))
sys.path.insert(0, str(ROOT / "tests"))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Mỗi test dùng thư mục dữ liệu riêng và keyring giả trong bộ nhớ."""
    monkeypatch.setenv("PDFCHECKER_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("VT_API_KEY", raising=False)
    import keyring
    from keyring.backend import KeyringBackend
    from core import config_manager

    class MemKeyring(KeyringBackend):
        priority = 1
        def __init__(self):
            self.store = {}
        def get_password(self, service, username):
            return self.store.get((service, username))
        def set_password(self, service, username, password):
            self.store[(service, username)] = password
        def delete_password(self, service, username):
            self.store.pop((service, username), None)

    keyring.set_keyring(MemKeyring())
    config_manager.reset_backend_cache()
    yield
    config_manager.reset_backend_cache()


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    from make_samples import build_samples
    paths = build_samples(tmp_path_factory.mktemp("samples"))
    for name, p in paths.items():
        try:
            open(p, "rb").close()
        except OSError as e:
            pytest.skip(f"Không đọc được mẫu '{name}' ({e}). Antivirus/Defender có thể đang chặn thư mục "
                        f"tests/.tmp: hãy thêm exclusion cho thư mục 'tests' rồi chạy lại.")
    return paths
