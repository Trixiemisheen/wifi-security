"""JSON settings persistence."""
import json
import os

from wifisec.core.config import SETTINGS_FILE

DEFAULTS = {
    "theme": "dev_cyan",
    "density": "comfortable",
    "font_size": 13,
    "start_page": "Dashboard",
    "default_interface": "",
    "wordlist_path": "",
    "update_on_startup": True,
    "onboarding_complete": False,
    "next_scan_reminder": "",
    "anonymize_exports_default": True,
    "confirm_password_reveal": True,
    "developer_mode": False,
    "verbose_logging": False,
    "demo_data": False,
    "new_device_alerts": True,
    "disconnect_alerts": True,
    "evil_twin_alerts": True,
}


def load_settings() -> dict:
    settings = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            settings.update(json.load(f))
    except (OSError, json.JSONDecodeError):
        pass
    return settings


def save_settings(settings: dict) -> None:
    os.makedirs(os.path.dirname(SETTINGS_FILE), exist_ok=True)
    # Merge over the saved values so saving one section never resets
    # unrelated preferences (wordlist path, onboarding, reminders...).
    merged = {**load_settings(), **settings}
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=4)