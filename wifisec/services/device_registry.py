"""Persisted, local-only device labels, trust marks and sighting history.

This is what makes the Local Device Inventory actionable without touching
other people's traffic: the user names devices, marks them trusted, and
the app remembers first/last seen, IP changes and online/offline
transitions from the OS neighbor cache. Blocking a device remains a
router-admin action; the UI guides the user there with the MAC ready.
No ARP spoofing, deauthentication, or other "kick" tricks are used.
"""
import json
import os
import socket
from datetime import datetime, timezone

from wifisec.core.config import DATA_DIR

REGISTRY_FILE = os.path.join(DATA_DIR, "device_registry.json")
_MAX_EVENTS = 100


def normalise_mac(mac):
    return str(mac or "").strip().upper().replace("-", ":")


def _now(now=None):
    return now or datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_registry(path=None):
    try:
        with open(path or REGISTRY_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return {normalise_mac(mac): dict(entry)
                    for mac, entry in data.items() if isinstance(entry, dict)}
    except (OSError, json.JSONDecodeError, TypeError):
        pass
    return {}


def save_registry(registry, path=None):
    target = path or REGISTRY_FILE
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    temporary = f"{target}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(registry, handle, indent=2, sort_keys=True)
    os.replace(temporary, target)
    return target


def _event(entry, kind, at, detail=""):
    events = entry.setdefault("events", [])
    events.append({"kind": kind, "at": at, "detail": detail})
    del events[:-_MAX_EVENTS]


def record_observations(rows, path=None, now=None):
    """Fold one neighbor-cache read into the registry; return enriched rows.

    Devices absent from this read (but seen before) are marked offline;
    their history stays available via :func:`tracked_devices`.
    """
    at = _now(now)
    registry = load_registry(path)
    seen = set()
    enriched = []
    for row in rows:
        mac = normalise_mac(row.get("mac"))
        if not mac:
            continue
        seen.add(mac)
        entry = registry.get(mac)
        if entry is None:
            entry = {
                "label": "", "trusted": None, "hostname": "",
                "first_seen": at, "last_seen": at,
                "ips": [], "online": True, "events": [],
            }
            registry[mac] = entry
            _event(entry, "first_seen", at, row.get("ip", ""))
        ip = str(row.get("ip") or "")
        if ip and ip not in entry.setdefault("ips", []):
            if entry["ips"]:
                _event(entry, "ip_changed", at, f"{entry['ips'][-1]} -> {ip}")
            entry["ips"].append(ip)
        if not entry.get("online", True):
            _event(entry, "online", at, ip)
        entry["online"] = True
        entry["last_seen"] = at
        entry["vendor"] = row.get("vendor") or entry.get("vendor", "")
        enriched.append(_enrich(row, mac, entry))
    for mac, entry in registry.items():
        if mac not in seen and entry.get("online"):
            entry["online"] = False
            _event(entry, "offline", at, "")
    save_registry(registry, path)
    return enriched


def _enrich(row, mac, entry):
    merged = dict(row)
    merged.update({
        "mac": mac,
        "label": entry.get("label", ""),
        "trusted": entry.get("trusted"),
        "hostname": entry.get("hostname", ""),
        "first_seen": entry.get("first_seen", ""),
        "last_seen": entry.get("last_seen", ""),
        "ips": list(entry.get("ips", [])),
        "online": bool(entry.get("online", True)),
        "events": list(entry.get("events", [])),
    })
    return merged


def tracked_devices(path=None):
    """All remembered devices, most recently seen first."""
    registry = load_registry(path)
    rows = [
        _enrich({"ip": (entry.get("ips") or [""])[-1],
                 "vendor": entry.get("vendor", ""),
                 "interface": "", "state": "Online" if entry.get("online") else "Offline"},
                mac, entry)
        for mac, entry in registry.items()
    ]
    return sorted(rows, key=lambda row: row["last_seen"], reverse=True)


def _update(mac, path, **changes):
    registry = load_registry(path)
    key = normalise_mac(mac)
    entry = registry.setdefault(key, {
        "label": "", "trusted": None, "hostname": "",
        "first_seen": _now(), "last_seen": _now(),
        "ips": [], "online": False, "events": [],
    })
    entry.update(changes)
    save_registry(registry, path)
    return entry


def set_label(mac, label, path=None):
    return _update(mac, path, label=str(label or "").strip()[:80])


def set_trusted(mac, trusted, path=None):
    """trusted: True (mine), False (not recognised), None (undecided)."""
    return _update(mac, path, trusted=trusted)


def set_hostname(mac, hostname, path=None):
    return _update(mac, path, hostname=str(hostname or "").strip()[:120])


def resolve_hostname(ip):
    """Best-effort reverse-DNS/mDNS name for a local address, or ''."""
    try:
        name, _aliases, _addrs = socket.gethostbyaddr(str(ip))
    except (OSError, UnicodeError):
        return ""
    name = str(name or "").strip().rstrip(".")
    return "" if name == str(ip) else name
