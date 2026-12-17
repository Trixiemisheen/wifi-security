"""In-memory developer log, shown in Settings when developer mode is on."""
import logging
from collections import deque
from datetime import datetime

_MAX_ENTRIES = 500
_entries = deque(maxlen=_MAX_ENTRIES)
_enabled = False


def set_enabled(enabled):
    global _enabled
    _enabled = bool(enabled)
    if _enabled:
        log("Developer logging enabled")


def is_enabled():
    return _enabled


def log(message):
    """Record a developer log line (kept in memory only)."""
    stamp = datetime.now().strftime("%H:%M:%S")
    _entries.append(f"[{stamp}] {message}")
    logging.getLogger("wifisec").debug(message)


def entries():
    return list(_entries)


def clear():
    _entries.clear()
