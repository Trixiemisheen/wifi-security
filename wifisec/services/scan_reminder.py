"""Local reminder scheduling for the Scan Journal."""
from datetime import datetime, timedelta

from wifisec.services import settings


class ScanReminderError(Exception):
    """Raised when a saved scan reminder cannot be interpreted."""


def schedule(days, now=None):
    if days < 1:
        raise ValueError("Reminder delay must be at least one day.")
    scheduled_at = (now or datetime.now().astimezone()) + timedelta(days=days)
    values = settings.load_settings()
    values["next_scan_reminder"] = scheduled_at.isoformat(timespec="minutes")
    settings.save_settings(values)
    return scheduled_at


def clear():
    values = settings.load_settings()
    values["next_scan_reminder"] = ""
    settings.save_settings(values)


def scheduled():
    value = settings.load_settings().get("next_scan_reminder", "")
    if not value:
        return None
    try:
        scheduled_at = datetime.fromisoformat(value)
    except (TypeError, ValueError) as error:
        raise ScanReminderError("The saved scan reminder has an invalid date.") from error

    return scheduled_at


def is_due(scheduled_at, now=None):
    current_time = now or datetime.now().astimezone()
    if scheduled_at.tzinfo is None and current_time.tzinfo is not None:
        current_time = current_time.replace(tzinfo=None)
    elif scheduled_at.tzinfo is not None and current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=scheduled_at.tzinfo)
    return scheduled_at <= current_time
