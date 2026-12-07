from datetime import datetime

import pytest

from wifisec.services import scan_reminder, settings


def test_scan_reminder_can_be_scheduled_checked_and_cleared(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SETTINGS_FILE", str(tmp_path / "settings.json"))
    now = datetime.fromisoformat("2026-12-01T10:00:00+03:00")

    scheduled = scan_reminder.schedule(3, now=now)

    assert scheduled == datetime.fromisoformat("2026-12-04T10:00:00+03:00")
    assert scan_reminder.scheduled() == scheduled.replace(second=0, microsecond=0)
    assert not scan_reminder.is_due(scheduled, now=now)
    assert scan_reminder.is_due(scheduled, now=scheduled)

    scan_reminder.clear()

    assert scan_reminder.scheduled() is None


def test_scan_reminder_rejects_invalid_delays_and_dates(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SETTINGS_FILE", str(tmp_path / "settings.json"))

    with pytest.raises(ValueError, match="at least one day"):
        scan_reminder.schedule(0)

    settings.save_settings({"next_scan_reminder": "not-a-date"})
    with pytest.raises(scan_reminder.ScanReminderError, match="invalid date"):
        scan_reminder.scheduled()
