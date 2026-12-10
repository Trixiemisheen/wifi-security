import json
import os

import pytest

from wifisec.services import local_backup, scan_history, settings


def _configure_paths(tmp_path, monkeypatch):
    settings_path = tmp_path / "data" / "settings.json"
    history_path = tmp_path / "data" / "scan_history.json"
    monkeypatch.setattr(settings, "SETTINGS_FILE", str(settings_path))
    monkeypatch.setattr(scan_history, "HISTORY_FILE", str(history_path))
    settings.save_settings({"theme": "dark", "default_interface": "Wi-Fi"})
    scan_history.record_scan([{
        "ESSID": "Private Home",
        "BSSID": "00:11:22:33:44:55",
        "Channel": "6",
        "Encryption": "WPA2",
        "Quality(%)": 75,
    }])
    return settings_path, history_path


def test_backup_preview_and_restore_preserve_settings_and_scan_history(
    tmp_path, monkeypatch
):
    settings_path, history_path = _configure_paths(tmp_path, monkeypatch)
    backup_path = tmp_path / "wifisec.wifisec-backup.json"
    backup_path.write_bytes(local_backup.create_backup())

    settings.save_settings({"theme": "light"})
    scan_history.clear_history()
    preview = local_backup.inspect_backup(str(backup_path))

    assert preview["snapshots"] == 1
    assert preview["network_observations"] == 1
    assert "theme" in preview["settings_keys"]

    local_backup.restore_backup(str(backup_path))

    assert settings.load_settings()["theme"] == "dark"
    restored = scan_history.load_history()
    assert restored[0]["networks"][0]["ESSID"] == "Private Home"
    assert restored[0]["networks"][0]["BSSID"] == "00:11:22:33:44:55"
    assert settings_path.exists()
    assert history_path.exists()


def test_invalid_backup_does_not_change_existing_local_data(tmp_path, monkeypatch):
    settings_path, history_path = _configure_paths(tmp_path, monkeypatch)
    settings_before = settings_path.read_bytes()
    history_before = history_path.read_bytes()
    invalid_backup = tmp_path / "invalid.json"
    invalid_backup.write_text(
        json.dumps({
            "format": local_backup.BACKUP_FORMAT,
            "version": local_backup.BACKUP_VERSION,
            "created_at": "now",
            "settings": {},
            "scan_history": [{
                "timestamp": "now",
                "networks": [{"SSID": "not an allowed field"}],
            }],
        }),
        encoding="utf-8",
    )

    with pytest.raises(local_backup.LocalBackupError, match="unsupported"):
        local_backup.restore_backup(str(invalid_backup))

    assert settings_path.read_bytes() == settings_before
    assert history_path.read_bytes() == history_before


def test_backup_cannot_overwrite_application_data_files(tmp_path, monkeypatch):
    settings_path, _history_path = _configure_paths(tmp_path, monkeypatch)

    with pytest.raises(local_backup.LocalBackupError, match="separate file"):
        local_backup.save_backup(str(settings_path))


def test_restore_rejects_settings_with_invalid_types(tmp_path, monkeypatch):
    settings_path, _history_path = _configure_paths(tmp_path, monkeypatch)
    original_settings = settings_path.read_bytes()
    invalid_backup = tmp_path / "invalid-settings.json"
    invalid_backup.write_text(
        json.dumps({
            "format": local_backup.BACKUP_FORMAT,
            "version": local_backup.BACKUP_VERSION,
            "created_at": "now",
            "settings": {"update_on_startup": "yes"},
            "scan_history": [],
        }),
        encoding="utf-8",
    )

    with pytest.raises(local_backup.LocalBackupError, match="invalid type"):
        local_backup.restore_backup(str(invalid_backup))

    assert settings_path.read_bytes() == original_settings


def test_restore_rejects_nonstandard_json_constants(tmp_path, monkeypatch):
    settings_path, _history_path = _configure_paths(tmp_path, monkeypatch)
    original_settings = settings_path.read_bytes()
    invalid_backup = tmp_path / "nonstandard.json"
    invalid_backup.write_text(
        json.dumps({
            "format": local_backup.BACKUP_FORMAT,
            "version": local_backup.BACKUP_VERSION,
            "created_at": "now",
            "settings": {"custom_value": float("nan")},
            "scan_history": [],
        }),
        encoding="utf-8",
    )

    with pytest.raises(local_backup.LocalBackupError, match="valid UTF-8 JSON"):
        local_backup.restore_backup(str(invalid_backup))

    assert settings_path.read_bytes() == original_settings


def test_restore_rolls_back_first_file_if_second_replace_fails(
    tmp_path, monkeypatch
):
    settings_path, history_path = _configure_paths(tmp_path, monkeypatch)
    backup_path = tmp_path / "wifisec.wifisec-backup.json"
    backup_path.write_bytes(local_backup.create_backup())

    settings.save_settings({"theme": "light"})
    scan_history.clear_history()
    settings_changed = settings_path.read_bytes()
    real_replace = os.replace
    replace_count = 0

    def replace_with_one_failure(source, target):
        nonlocal replace_count
        replace_count += 1
        if replace_count == 2:
            raise OSError("simulated disk failure")
        return real_replace(source, target)

    monkeypatch.setattr(local_backup.os, "replace", replace_with_one_failure)
    with pytest.raises(local_backup.LocalBackupError, match="existing files"):
        local_backup.restore_backup(str(backup_path))

    assert settings_path.read_bytes() == settings_changed
    assert not history_path.exists()
