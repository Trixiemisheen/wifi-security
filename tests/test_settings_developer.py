"""Settings defaults/migration, developer log, demo data, system theme."""
import json

from wifisec.core.demo_data import DEMO_NETWORKS
from wifisec.services import devlog
from wifisec.services import settings as settings_service
from wifisec.ui.theme import build_qss, resolve_theme


def _point_settings_at(monkeypatch, tmp_path):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(settings_service, "SETTINGS_FILE", str(path))
    return path


def test_new_defaults_present(monkeypatch, tmp_path):
    _point_settings_at(monkeypatch, tmp_path)
    values = settings_service.load_settings()
    assert values["font_size"] == 13
    assert values["start_page"] == "Dashboard"
    assert values["anonymize_exports_default"] is True
    assert values["confirm_password_reveal"] is True
    assert values["developer_mode"] is False
    assert values["demo_data"] is False


def test_old_settings_file_migrates(monkeypatch, tmp_path):
    path = _point_settings_at(monkeypatch, tmp_path)
    path.write_text(json.dumps({"theme": "daylight", "density": "compact"}))
    values = settings_service.load_settings()
    assert values["theme"] == "daylight"
    assert values["developer_mode"] is False  # new key gets its default


def test_partial_save_preserves_unrelated_keys(monkeypatch, tmp_path):
    _point_settings_at(monkeypatch, tmp_path)
    settings_service.save_settings({"wordlist_path": "/tmp/words.txt",
                                    "onboarding_complete": True})
    settings_service.save_settings({"theme": "daylight"})
    values = settings_service.load_settings()
    assert values["theme"] == "daylight"
    assert values["wordlist_path"] == "/tmp/words.txt"
    assert values["onboarding_complete"] is True


def test_devlog_ring_buffer():
    devlog.clear()
    devlog.log("hello")
    devlog.log("world")
    entries = devlog.entries()
    assert entries[-2].endswith("hello")
    assert entries[-1].endswith("world")
    devlog.clear()
    assert devlog.entries() == []


def test_demo_networks_are_fictional_and_complete():
    assert len(DEMO_NETWORKS) >= 3
    for network in DEMO_NETWORKS:
        assert network["ESSID"].startswith("Demo")
        for key in ("BSSID", "Channel", "Encryption", "Quality(%)",
                    "Security Level"):
            assert key in network


def test_resolve_theme_system_and_unknown():
    assert resolve_theme("daylight") == "daylight"
    assert resolve_theme("nonsense") == "dev_cyan"
    assert resolve_theme("system") in {"daylight", "dev_cyan"}


def test_build_qss_font_size_clamped():
    assert "font-size: 15px" in build_qss("dev_cyan", "comfortable", 15)
    assert "font-size: 17px" in build_qss("dev_cyan", "comfortable", 99)
    assert "font-size: 13px" in build_qss("system", "comfortable", "bad")
