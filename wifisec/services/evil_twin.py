"""Local evil-twin baseline memory and alert cooldown.

The baseline remembers access points for the user's own network name(s):
seeded from the access point the user is actually connected to, then
kept current from scans. A new access point for a known name is only
promoted into the baseline after it has been seen calmly (``watch``,
never ``likely_twin``) in several separate scans -- an impostor must not
be able to teach the app that it belongs. Everything stays on this
device; nothing here is exported.
"""
import json
import os
import time
from datetime import datetime, timezone

from wifisec.core import evil_twin as core
from wifisec.core.config import DATA_DIR

BASELINE_FILE = os.path.join(DATA_DIR, "evil_twin_baseline.json")
PROMOTE_AFTER_SIGHTINGS = 3
ALERT_COOLDOWN_SECONDS = 3600


def _now_iso(now=None):
    if now is not None:
        return datetime.fromtimestamp(now, timezone.utc).isoformat(
            timespec="seconds")
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_baseline(path=None):
    try:
        with open(path or BASELINE_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, TypeError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    networks = data.get("networks")
    alerts = data.get("last_alerts")
    pending = data.get("pending")
    return {
        "networks": networks if isinstance(networks, dict) else {},
        "last_alerts": alerts if isinstance(alerts, dict) else {},
        "pending": pending if isinstance(pending, dict) else {},
    }


def save_baseline(state, path=None):
    target = path or BASELINE_FILE
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    temporary = f"{target}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
    os.replace(temporary, target)
    return target


def _entry_for(network, at, trusted=False):
    quality = None
    try:
        quality = max(0, min(100, int(
            str(network.get("Quality(%)")).rstrip("%"))))
    except (TypeError, ValueError):
        pass
    channel = str(network.get("Channel") or "")
    return {
        "encryption": str(network.get("Encryption") or ""),
        "channels": [channel] if channel else [],
        "max_quality": quality,
        "first_seen": at,
        "last_seen": at,
        "sightings": 1,
        "trusted": bool(trusted),
    }


def _touch(entry, network, at):
    entry["last_seen"] = at
    entry["sightings"] = int(entry.get("sightings") or 0) + 1
    channel = str(network.get("Channel") or "")
    channels = entry.setdefault("channels", [])
    if channel and channel not in channels:
        channels.append(channel)
    try:
        quality = max(0, min(100, int(
            str(network.get("Quality(%)")).rstrip("%"))))
    except (TypeError, ValueError):
        quality = None
    if quality is not None:
        current = entry.get("max_quality")
        entry["max_quality"] = quality if current is None else max(
            current, quality)
    # Never learn a security downgrade as the new normal.
    new_rank = core.security_rank(network.get("Encryption"))
    old_rank = core.security_rank(entry.get("encryption"))
    if new_rank is not None and (old_rank is None or new_rank > old_rank):
        entry["encryption"] = str(network.get("Encryption") or "")


def seed_from_connected(state, connected, at):
    """Trust the access point the user is joined to. Returns True if changed."""
    if not connected:
        return False
    essid = str(connected.get("ssid") or connected.get("ESSID") or "").strip()
    bssid = core.normalise_bssid(connected.get("bssid") or connected.get("BSSID"))
    if not essid or not bssid:
        return False
    known = state["networks"].setdefault(essid, {})
    if bssid in known:
        if not known[bssid].get("trusted"):
            known[bssid]["trusted"] = True
            return True
        return False
    known[bssid] = _entry_for(
        {
            "Encryption": connected.get("encryption", ""),
            "Channel": connected.get("channel", ""),
            "Quality(%)": connected.get("quality", ""),
        },
        at,
        trusted=True,
    )
    return True


def check_scan(networks, connected=None, path=None, now=None):
    """Assess one scan, update the baseline, return (findings, alerts).

    ``alerts`` holds plain messages for likely twins, suppressed per
    access point for the cooldown window so repeated scans do not nag.
    """
    stamp = time.time() if now is None else now
    at = _now_iso(stamp)
    state = load_baseline(path)
    if connected:
        # The link readout carries no encryption; take it from the scan
        # row for the connected access point so downgrade scoring works.
        connected_bssid = core.normalise_bssid(
            connected.get("bssid") or connected.get("BSSID"))
        for network in networks:
            if core.normalise_bssid(network.get("BSSID")) == connected_bssid:
                connected = {
                    **connected,
                    "encryption": connected.get("encryption")
                    or network.get("Encryption", ""),
                    "channel": connected.get("channel")
                    or network.get("Channel", ""),
                    "quality": connected.get("quality")
                    or network.get("Quality(%)", ""),
                }
                break
    seed_from_connected(state, connected, at)
    if connected:
        # Refresh a previously seeded entry's encryption from the scan.
        essid = str(connected.get("ssid") or "").strip()
        bssid = core.normalise_bssid(connected.get("bssid"))
        entry = state["networks"].get(essid, {}).get(bssid)
        if entry is not None and connected.get("encryption"):
            _touch(entry, {
                "Encryption": connected["encryption"],
                "Channel": connected.get("channel", ""),
                "Quality(%)": connected.get("quality", ""),
            }, at)

    findings = core.assess_networks(networks, state["networks"])
    by_identity = {}
    for network in networks:
        essid = str(network.get("ESSID") or "").strip()
        bssid = core.normalise_bssid(network.get("BSSID"))
        if essid and bssid:
            by_identity.setdefault((essid, bssid), network)

    pending = state.setdefault("pending", {})
    for finding in findings:
        essid, bssid = finding["essid"], finding["bssid"]
        network = by_identity.get((essid, bssid), {})
        known = state["networks"].get(essid)
        if known is None:
            continue  # not one of the user's known names; learn nothing
        if bssid in known:
            _touch(known[bssid], network, at)
            pending.pop(f"{essid}|{bssid}", None)
        elif finding["verdict"] == core.WATCH:
            key = f"{essid}|{bssid}"
            sightings = int(pending.get(key) or 0) + 1
            if sightings >= PROMOTE_AFTER_SIGHTINGS:
                known[bssid] = _entry_for(network, at)
                known[bssid]["sightings"] = sightings
                pending.pop(key, None)
            else:
                pending[key] = sightings
        # likely_twin: never promoted, however often it appears.

    alerts = []
    for finding in findings:
        if finding["verdict"] != core.LIKELY_TWIN:
            continue
        key = f"{finding['essid']}|{finding['bssid']}"
        last = state["last_alerts"].get(key)
        if last is not None and stamp - float(last) < ALERT_COOLDOWN_SECONDS:
            continue
        state["last_alerts"][key] = stamp
        alerts.append(
            f"Possible evil twin: a network using the name "
            f"\"{finding['essid']}\" looks like an impostor. "
            + " ".join(finding["reasons"])
            + " Do not join it; if you are connected to it, disconnect "
            "and check your router.")
    save_baseline(state, path)
    return findings, alerts


def record_connected(connected, path=None, now=None):
    """Seed/refresh the baseline from the current link; writes only on change."""
    state = load_baseline(path)
    if seed_from_connected(state, connected, _now_iso(now)):
        save_baseline(state, path)
        return True
    return False


def assess_latest(networks, path=None):
    """Read-only assessment of a scan against the stored baseline."""
    state = load_baseline(path)
    return core.assess_networks(networks, state["networks"]), state
