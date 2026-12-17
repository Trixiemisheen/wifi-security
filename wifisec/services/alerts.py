"""Local alert helpers: new-device detection and disconnect bursts.

Everything here is local and read-only. A disconnect burst is *consistent
with* a deauthentication attack, but also with a rebooting router or weak
signal, so wording stays cautious.
"""
import json
import os
import time

from wifisec.core.config import DATA_DIR

KNOWN_DEVICES_FILE = os.path.join(DATA_DIR, "known_devices.json")


def _normalise_mac(mac):
    return str(mac or "").strip().upper().replace("-", ":")


def load_known_devices(path=None):
    try:
        with open(path or KNOWN_DEVICES_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
        return {_normalise_mac(mac) for mac in data if _normalise_mac(mac)}
    except (OSError, json.JSONDecodeError, TypeError):
        return None  # None means "no baseline yet"


def save_known_devices(macs, path=None):
    target = path or KNOWN_DEVICES_FILE
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(sorted(macs), handle, indent=2)


def check_new_devices(rows, path=None):
    """Return device rows never seen before; first run only sets a baseline."""
    seen_now = {}
    for row in rows:
        mac = _normalise_mac(row.get("mac"))
        if mac:
            seen_now[mac] = row
    known = load_known_devices(path)
    if known is None:
        save_known_devices(seen_now.keys(), path)
        return []
    new_rows = [row for mac, row in seen_now.items() if mac not in known]
    if new_rows:
        save_known_devices(known | seen_now.keys(), path)
    return new_rows


class DisconnectTracker:
    """Alert when disconnects cluster: >= threshold within the window."""

    def __init__(self, threshold=3, window_seconds=600, cooldown_seconds=1800):
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._was_connected = None
        self._disconnects = []
        self._last_alert = None

    def observe(self, connected, now=None):
        """Feed a connection sample; returns an alert message or None."""
        now = time.monotonic() if now is None else now
        alert = None
        if self._was_connected and not connected:
            self._disconnects = [
                stamp for stamp in self._disconnects
                if now - stamp <= self.window_seconds
            ]
            self._disconnects.append(now)
            cooled = (
                self._last_alert is None
                or now - self._last_alert >= self.cooldown_seconds
            )
            if len(self._disconnects) >= self.threshold and cooled:
                self._last_alert = now
                minutes = max(1, round(self.window_seconds / 60))
                alert = (
                    f"Your Wi-Fi disconnected {len(self._disconnects)} times "
                    f"in {minutes} minutes. That can happen with a rebooting "
                    "router or weak signal, but it is also what a "
                    "deauthentication attack looks like. If it continues, "
                    "check the router and consider changing the Wi-Fi "
                    "password."
                )
        self._was_connected = bool(connected)
        return alert
