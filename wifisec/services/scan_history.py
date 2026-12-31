"""Local scan snapshot storage and cautious comparisons."""
import json
import os
import tempfile
from datetime import datetime

from wifisec.core import evil_twin
from wifisec.core.config import DATA_DIR

HISTORY_FILE = os.path.join(DATA_DIR, "scan_history.json")
MAX_SNAPSHOTS = 200
NETWORK_FIELDS = (
    "ESSID",
    "BSSID",
    "Channel",
    "Encryption",
    "Quality(%)",
    "Security Level",
)


class ScanHistoryError(Exception):
    """Raised when the local scan journal cannot be read or written."""


def load_history():
    try:
        with open(HISTORY_FILE, encoding="utf-8") as history_file:
            history = json.load(history_file)
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ScanHistoryError(f"Could not read local scan history: {error}") from error

    return validate_history(history)


def validate_history(history):
    """Validate the persisted scan-history structure and return it unchanged."""
    if not isinstance(history, list):
        raise ScanHistoryError("Local scan history has an invalid format.")
    for snapshot in history:
        if (
            not isinstance(snapshot, dict)
            or not isinstance(snapshot.get("timestamp"), str)
            or not isinstance(snapshot.get("networks"), list)
            or any(not isinstance(network, dict) for network in snapshot["networks"])
        ):
            raise ScanHistoryError("Local scan history has an invalid format.")
    return history


def record_scan(networks):
    history = load_history()
    snapshot = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "networks": [
            {field: network.get(field, "") for field in NETWORK_FIELDS}
            for network in networks
        ],
    }
    history.append(snapshot)
    history = history[-MAX_SNAPSHOTS:]

    directory = os.path.dirname(HISTORY_FILE) or "."
    temporary_path = None
    try:
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix=".scan_history_",
            suffix=".tmp",
            delete=False,
        ) as history_file:
            temporary_path = history_file.name
            json.dump(history, history_file, indent=2)
            history_file.write("\n")
        os.replace(temporary_path, HISTORY_FILE)
    except OSError as error:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise ScanHistoryError(f"Could not save local scan history: {error}") from error
    return snapshot


def clear_history():
    try:
        os.remove(HISTORY_FILE)
    except FileNotFoundError:
        pass
    except OSError as error:
        raise ScanHistoryError(f"Could not clear local scan history: {error}") from error


def _bssid_key(network):
    bssid = str(network.get("BSSID", "")).strip().lower()
    return bssid.replace(":", "").replace("-", "") or None


def _security_rank(encryption):
    encryption = str(encryption or "").upper()
    if "WPA2" in encryption and "WPA3" in encryption:
        return 3
    if "WPA3" in encryption:
        return 4
    if "WPA2" in encryption:
        return 3
    if "WPA" in encryption:
        return 2
    if "WEP" in encryption:
        return 1
    if encryption in ("OPEN", "NONE"):
        return 0
    if not encryption:
        return None
    return None


def compare_snapshots(previous, current):
    """Compare two snapshots by BSSID; omit uncertain identity matches."""
    previous_networks = previous["networks"]
    current_networks = current["networks"]
    untracked = sum(_bssid_key(network) is None for network in previous_networks)
    untracked += sum(_bssid_key(network) is None for network in current_networks)
    result = {"events": [], "inconclusive": False, "untracked": untracked}

    if not previous_networks or not current_networks:
        result["inconclusive"] = True
        return result

    previous_by_bssid = {
        _bssid_key(network): network
        for network in previous_networks
        if _bssid_key(network) is not None
    }
    current_by_bssid = {
        _bssid_key(network): network
        for network in current_networks
        if _bssid_key(network) is not None
    }

    # Evil-twin assessment: the previous snapshot is the baseline of
    # known access points per network name. Likely twins keep the
    # long-standing possible_rogue_ap kind; calmer new access points
    # (mesh nodes, extenders) are watch events, not alarms.
    baseline = {}
    for network in previous_by_bssid.values():
        essid = str(network.get("ESSID") or "").strip()
        bssid = evil_twin.normalise_bssid(network.get("BSSID"))
        if essid and essid != "<HIDDEN>" and bssid:
            channel = str(network.get("Channel") or "")
            try:
                quality = int(str(network.get("Quality(%)")).rstrip("%"))
            except (TypeError, ValueError):
                quality = None
            baseline.setdefault(essid, {})[bssid] = {
                "encryption": network.get("Encryption") or "",
                "channels": [channel] if channel else [],
                "max_quality": quality,
            }
    twin_findings = {
        (finding["essid"], finding["bssid"]): finding
        for finding in evil_twin.assess_networks(current_networks, baseline)
    }

    for bssid, network in current_by_bssid.items():
        if bssid not in previous_by_bssid:
            essid = str(network.get("ESSID") or "").strip()
            finding = twin_findings.get(
                (essid, evil_twin.normalise_bssid(network.get("BSSID"))))
            if finding and finding["verdict"] != evil_twin.CLEAR:
                kind = (
                    "possible_rogue_ap"
                    if finding["verdict"] == evil_twin.LIKELY_TWIN
                    else "evil_twin_watch"
                )
                label = (
                    "Likely evil twin"
                    if kind == "possible_rogue_ap"
                    else "New access point for a known network (watch)"
                )
                result["events"].append({
                    "kind": kind,
                    "network": network,
                    "details": f"{label}: " + " ".join(finding["reasons"])
                    + " Review before joining.",
                })
            else:
                result["events"].append({
                    "kind": "new",
                    "network": network,
                    "details": (
                        "First seen; security: "
                        f"{network.get('Encryption') or 'unknown'}"
                    ),
                })

    for bssid, network in previous_by_bssid.items():
        if bssid not in current_by_bssid:
            result["events"].append({
                "kind": "not_seen",
                "network": network,
                "details": "Not detected in the latest scan",
            })
            continue

        old_network = network
        new_network = current_by_bssid[bssid]
        old_encryption = str(old_network.get("Encryption") or "unknown")
        new_encryption = str(new_network.get("Encryption") or "unknown")
        if old_encryption.upper() != new_encryption.upper():
            old_rank = _security_rank(old_encryption)
            new_rank = _security_rank(new_encryption)
            kind = (
                "security_downgrade"
                if old_rank is not None and new_rank is not None and new_rank < old_rank
                else "security_change"
            )
            result["events"].append({
                "kind": kind,
                "network": new_network,
                "details": f"{old_encryption} -> {new_encryption}",
            })

        old_channel = str(old_network.get("Channel") or "")
        new_channel = str(new_network.get("Channel") or "")
        if old_channel and new_channel and old_channel != new_channel:
            result["events"].append({
                "kind": "channel_change",
                "network": new_network,
                "details": f"Channel {old_channel} -> {new_channel}",
            })

    return result


def signal_history(history, snapshot_limit=12):
    """Return recent signal samples grouped by BSSID."""
    if snapshot_limit <= 0:
        return []

    snapshots = history[-snapshot_limit:]
    networks_by_bssid = {}
    for snapshot_index, snapshot in enumerate(snapshots):
        for network in snapshot["networks"]:
            key = _bssid_key(network)
            if key is None:
                continue
            entry = networks_by_bssid.setdefault(
                key,
                {
                    "network": network,
                    "qualities": [None] * len(snapshots),
                },
            )
            entry["network"] = network
            quality = network.get("Quality(%)")
            try:
                quality = int(str(quality).rstrip("%"))
            except (TypeError, ValueError):
                quality = None
            if quality is not None:
                entry["qualities"][snapshot_index] = max(0, min(100, quality))

    return list(networks_by_bssid.values())
