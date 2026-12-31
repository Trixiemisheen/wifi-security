"""Build a shareable, privacy-conscious summary from local scan snapshots."""
import os
import re
from datetime import datetime

from wifisec.core.config import REPORTS_DIR
from wifisec.core.scanner import wps_label, wps_state
from wifisec.services.scan_history import compare_snapshots

SECURITY_SCORES = {
    "WPA3": 100,
    "WPA3 Transition": 80,
    "WPA2": 80,
    "WPA": 45,
    "WEP": 25,
    "OPEN": 0,
}


def _classify(encryption):
    value = str(encryption or "").upper()
    if "WPA2" in value and "WPA3" in value:
        return "WPA3 Transition"
    if "WPA3" in value:
        return "WPA3"
    if "WPA2" in value:
        return "WPA2"
    if "WPA" in value:
        return "WPA"
    if "WEP" in value:
        return "WEP"
    if value in ("OPEN", "NONE"):
        return "OPEN"
    return "Unknown"


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


WPS_DEDUCTION = 15


def _recommendations(counts, wps_on=0):
    recommendations = []
    if wps_on:
        recommendations.append(
            "HIGH PRIORITY - WPS is on for at least one observed network. "
            "WPS PIN mode is a known weak door into many routers; if you "
            "administer one, disable WPS (PIN and push-button) in the "
            "router admin page.")
    if counts["WPA3 Transition"]:
        recommendations.append(
            "NOTE - WPA2/WPA3 transition mode keeps WPA2 compatibility enabled. "
            "If all devices support WPA3, consider WPA3-only; a passive scan cannot "
            "identify which protocol clients negotiate.")
    if counts["OPEN"]:
        recommendations.append(
            "HIGH PRIORITY - If you administer an open network, enable WPA3-Personal "
            "or WPA2-AES with a unique passphrase. Avoid sensitive activity on open "
            "networks you do not control.")
    if counts["WPA"] or counts["WEP"]:
        recommendations.append(
            "HIGH PRIORITY - If you administer a network using legacy WPA or WEP, "
            "upgrade to WPA2-AES at minimum or WPA3, and update router firmware.")
    if counts["WPA2"]:
        recommendations.append(
            "NEXT STEP - WPA2 is widely supported. Consider WPA3 when compatible "
            "and use a unique, long passphrase.")
    if counts["Unknown"]:
        recommendations.append(
            "VERIFY - Check unknown security modes in the router settings; a passive "
            "scan cannot confirm configuration details.")
    if not any(counts.values()):
        recommendations.append(
            "Run another scan in range of the access points you want to assess.")
    if not recommendations:
        recommendations.append(
            "No recognized weak or open modes were observed. Keep router firmware "
            "current and use a unique, long passphrase.")
    return recommendations


def _bssid_key(network):
    bssid = str(network.get("BSSID", "")).strip().lower()
    return bssid.replace(":", "").replace("-", "") or None


def _network_aliases(history):
    aliases = {}
    for snapshot in history[-2:]:
        for network in snapshot["networks"]:
            key = _bssid_key(network)
            if key and key not in aliases:
                aliases[key] = f"Network {len(aliases) + 1}"
    return aliases


def _network_label(network, index, anonymize, aliases):
    if anonymize:
        return aliases.get(_bssid_key(network), f"Network {index}")
    return str(network.get("ESSID") or "<hidden>")


def _format_changes(history, anonymize, aliases):
    if len(history) < 2:
        return ["No earlier snapshot is available yet."]

    comparison = compare_snapshots(history[-2], history[-1])
    if comparison["inconclusive"]:
        return ["Comparison inconclusive because one of the scans found no networks."]

    events = comparison["events"]
    lines = []
    for index, event in enumerate(events, 1):
        label = _network_label(event["network"], index, anonymize, aliases)
        details = event["details"]
        if anonymize:
            # Event details must never leak identifiers into an
            # anonymised passport, whatever produced them.
            details = re.sub(
                r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
                "Redacted", details)
        if not anonymize:
            network = event["network"]
            identity = str(network.get("BSSID") or "")
            if identity:
                details = f"{details}; BSSID: {identity}"
        lines.append(f"- {label}: {event['kind'].replace('_', ' ')} - {details}")

    if not lines:
        lines.append("No BSSID-matched changes were detected.")
    if comparison["untracked"]:
        lines.append(
            f"{comparison['untracked']} observation(s) without a BSSID were "
            "excluded from comparison."
        )
    return lines


def build_security_passport(history, anonymize=True):
    """Return a text passport for the latest snapshot and its previous comparison."""
    if not history:
        return "No scan history is available. Run a scan before creating a passport.\n"

    latest = history[-1]
    networks = latest["networks"]
    aliases = _network_aliases(history)
    counts = {name: 0 for name in (*SECURITY_SCORES, "Unknown")}
    scores = []
    wps_on = 0
    for network in networks:
        category = _classify(network.get("Encryption"))
        counts[category] += 1
        if wps_state(network) is True:
            wps_on += 1
        if category != "Unknown":
            score = SECURITY_SCORES[category]
            if wps_state(network) is True:
                # Only a confirmed WPS-on deducts; unknown never does.
                score = max(0, score - WPS_DEDUCTION)
            scores.append(score)

    lines = [
        "WI-FI SECURITY PASSPORT",
        "=" * 24,
        f"Generated: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Latest scan: {latest['timestamp']}",
        f"Observed access points: {len(networks)}",
        "Scope: Nearby broadcasts only; these networks may not be yours.",
        "",
    ]

    if not networks:
        lines.extend([
            "Observed security profile: INCONCLUSIVE",
            "No access points were found in the latest scan; no score was assigned.",
        ])
    elif scores:
        score = round(sum(scores) / len(scores))
        lines.extend([
            f"Observed security profile: Grade {_grade(score)} ({score}/100)",
            f"Scoring coverage: {len(scores)} of {len(networks)} network(s); "
            "unknown modes are excluded.",
        ])
    else:
        lines.extend([
            "Observed security profile: NOT RATED",
            "No recognized security modes were available to score.",
        ])

    lines.extend(["", "SECURITY MIX"])
    for category, count in counts.items():
        lines.append(f"  {category}: {count}")
    lines.append(f"  WPS observed on: {wps_on}")

    lines.extend(["", "RECOMMENDED NEXT STEPS"])
    recommendations = (
        _recommendations(counts, wps_on)
        if networks
        else ["Run another scan in range of the access points you want to assess."]
    )
    lines.extend(f"  - {item}" for item in recommendations)

    lines.extend(["", "CHANGES SINCE PREVIOUS SCAN"])
    lines.extend(
        f"  {item}" for item in _format_changes(history, anonymize, aliases))

    lines.extend(["", "OBSERVED NETWORKS"])
    if networks:
        for index, network in enumerate(networks, 1):
            label = _network_label(network, index, anonymize, aliases)
            details = [
                f"security: {network.get('Encryption') or 'unknown'}",
                f"channel: {network.get('Channel') or 'unknown'}",
                f"WPS: {wps_label(network).lower()}",
            ]
            if not anonymize:
                bssid = network.get("BSSID")
                if bssid:
                    details.append(f"BSSID: {bssid}")
            lines.append(f"  - {label} ({'; '.join(details)})")
    else:
        lines.append("  - None")

    lines.extend([
        "",
        "ABOUT THIS SCORE",
        "Protocol-only average: WPA3=100, WPA3 transition=80 (scored at WPA2 level "
        "because WPA2 remains enabled), WPA2=80, WPA=45, WEP=25, open=0. "
        "Grades: A (90-100), B (75-89), C (60-74), D (40-59), F (0-39). "
        "A confirmed WPS-on network loses 15 points; WPS unknown (the scan "
        "did not expose it) is never deducted.",
        "This passive snapshot does not verify ownership, passphrases, router "
        "configuration, firmware, or client isolation. A network appearing or "
        "not appearing is not proof of an attack; signal range and address "
        "randomization can affect comparisons.",
        "",
    ])
    return "\n".join(lines)


def save_clean_security_passport(history, output_dir=None):
    """Write an anonymized passport to the local reports directory."""
    if not history:
        raise ValueError("A scan is required before exporting a clean report.")

    output_dir = output_dir or REPORTS_DIR
    os.makedirs(output_dir, exist_ok=True)
    filename = (
        "wifi_security_passport_clean_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.txt"
    )
    path = os.path.join(output_dir, filename)
    report = build_security_passport(history, anonymize=True)
    with open(path, "w", encoding="utf-8") as report_file:
        report_file.write(report)
    return path
