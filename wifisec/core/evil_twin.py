"""Evil-twin scoring: pure logic, no I/O.

A finding compares one observed access point against the baseline of
access points already known for that network name. Verdicts are
``clear`` / ``watch`` / ``likely_twin`` with plain-English reasons.
Reasons never embed network names or BSSIDs, so they are safe to put in
anonymised exports.

Honest limit: a twin using the same security, a cloned BSSID and the
same channel cannot be distinguished from the real access point without
monitor-mode hardware. This module never claims otherwise.
"""

CLEAR = "clear"
WATCH = "watch"
LIKELY_TWIN = "likely_twin"

LIMIT_NOTE = (
    "A twin that copies the real access point exactly -- same security, "
    "cloned BSSID, same channel -- cannot be told apart without "
    "monitor-mode hardware."
)


def normalise_bssid(bssid):
    text = str(bssid or "").strip().upper().replace("-", ":")
    return text if len(text.replace(":", "")) == 12 else ""


def _oui(bssid):
    return normalise_bssid(bssid)[:8]


def security_rank(encryption):
    """Rank an encryption label; None when unknown (never guessed)."""
    text = str(encryption or "").upper()
    if "WPA3" in text and "WPA2" in text:
        return 3
    if "WPA3" in text:
        return 4
    if "WPA2" in text:
        return 3
    if "WPA" in text:
        return 2
    if "WEP" in text:
        return 1
    if text in ("OPEN", "NONE"):
        return 0
    return None


def _security_name(rank):
    return {0: "open", 1: "WEP", 2: "WPA", 3: "WPA2", 4: "WPA3"}.get(rank)


def band_for_channel(channel):
    try:
        number = int(str(channel).strip())
    except (TypeError, ValueError):
        return None
    if 1 <= number <= 14:
        return "2.4 GHz"
    if 32 <= number <= 177:
        return "5 GHz"
    return None


def _quality(network):
    try:
        return max(0, min(100, int(str(network.get("Quality(%)")).rstrip("%"))))
    except (TypeError, ValueError):
        return None


def _entry_bands(entry):
    bands = set()
    for channel in entry.get("channels") or []:
        band = band_for_channel(channel)
        if band:
            bands.add(band)
    return bands


def assess_networks(networks, baseline):
    """Score each observed network against ``baseline``.

    ``baseline`` maps SSID -> {BSSID -> entry} where entry may carry
    ``encryption``, ``channels`` and ``max_quality``. Returns one finding
    dict per network that has a name and a BSSID.
    """
    baseline = baseline or {}
    # Duplicate SSID+BSSID on different channels in the same scan.
    channels_by_identity = {}
    for network in networks:
        essid = str(network.get("ESSID") or "").strip()
        bssid = normalise_bssid(network.get("BSSID"))
        if essid and bssid:
            channels_by_identity.setdefault((essid, bssid), set()).add(
                str(network.get("Channel") or ""))

    findings = []
    for network in networks:
        essid = str(network.get("ESSID") or "").strip()
        bssid = normalise_bssid(network.get("BSSID"))
        if not essid or essid == "<HIDDEN>" or not bssid:
            continue
        known = {
            normalise_bssid(key): entry
            for key, entry in (baseline.get(essid) or {}).items()
            if normalise_bssid(key)
        }
        finding = {
            "essid": essid,
            "bssid": bssid,
            "verdict": CLEAR,
            "score": 0,
            "reasons": [],
            "known_bssids": sorted(known),
        }
        findings.append(finding)
        if not known:
            finding["reasons"].append(
                "First time this network name has been seen; there is no "
                "known access point to compare it with yet.")
            continue

        score = 0
        reasons = finding["reasons"]
        rank = security_rank(network.get("Encryption"))
        known_ranks = [
            value for entry in known.values()
            if (value := security_rank(entry.get("encryption"))) is not None
        ]
        best_known_rank = max(known_ranks) if known_ranks else None

        duplicates = channels_by_identity.get((essid, bssid), set())
        if len({c for c in duplicates if c}) > 1:
            score += 5
            reasons.append(
                "The same access-point address is broadcasting this name "
                "on more than one channel at once, which a single real "
                "access point does not do.")

        if bssid in known:
            own_rank = security_rank(known[bssid].get("encryption"))
            if rank is not None and own_rank is not None and rank < own_rank:
                score += 4 if rank <= 1 else 2
                reasons.append(
                    f"This known access point now offers "
                    f"{_security_name(rank)} security, weaker than the "
                    f"{_security_name(own_rank)} it used before.")
            if not reasons:
                reasons.append("Matches a known access point for this network.")
        else:
            score += 1
            reasons.append(
                "Same network name as a known network, but from an "
                "access point that has not been seen before. A new mesh "
                "node or extender can look like this.")
            if _oui(bssid) in {_oui(key) for key in known}:
                reasons.append(
                    "Its hardware vendor matches the known access point, "
                    "which fits a mesh node or extender from the same kit.")
            else:
                score += 2
                reasons.append(
                    "Its hardware vendor differs from the known access "
                    "point, which does not fit the same router or mesh kit.")
            if rank is not None and best_known_rank is not None \
                    and rank < best_known_rank:
                score += 4 if rank <= 1 else 2
                reasons.append(
                    f"It offers {_security_name(rank)} security while the "
                    f"known network uses {_security_name(best_known_rank)} "
                    "-- a classic impostor trick to lure devices onto the "
                    "weaker copy.")
            band = band_for_channel(network.get("Channel"))
            known_bands = set()
            for entry in known.values():
                known_bands |= _entry_bands(entry)
            if band and known_bands and band not in known_bands:
                score += 1
                reasons.append(
                    f"It is on the {band} band, where this network has "
                    "not been seen before.")
            quality = _quality(network)
            known_quality = [
                entry["max_quality"] for entry in known.values()
                if isinstance(entry.get("max_quality"), (int, float))
            ]
            if quality is not None and known_quality:
                jump = quality - max(known_quality)
                if quality >= 80 and jump >= 30:
                    score += 2
                    reasons.append(
                        "Its signal is suddenly far stronger than the "
                        "known access point ever gets here.")
                elif jump >= 20:
                    score += 1
                    reasons.append(
                        "Its signal is notably stronger than the known "
                        "access point usually is here.")

        finding["score"] = score
        finding["verdict"] = (
            LIKELY_TWIN if score >= 5 else WATCH if score >= 1 else CLEAR)
    return findings


def summarise(findings):
    """Counts plus the worst verdict, for dashboard-style display."""
    counts = {CLEAR: 0, WATCH: 0, LIKELY_TWIN: 0}
    for finding in findings:
        counts[finding["verdict"]] = counts.get(finding["verdict"], 0) + 1
    worst = (
        LIKELY_TWIN if counts[LIKELY_TWIN]
        else WATCH if counts[WATCH] else CLEAR)
    return {"counts": counts, "worst": worst, "total": len(findings)}


def format_finding(finding, anonymize=False):
    """One-line verdict + reasons; anonymised form carries no identifiers."""
    label = {
        CLEAR: "Clear",
        WATCH: "Watch",
        LIKELY_TWIN: "Likely evil twin",
    }[finding["verdict"]]
    reasons = " ".join(finding["reasons"])
    if anonymize:
        return f"{label}: {reasons}"
    return f"{label} -- {finding['essid']} ({finding['bssid']}): {reasons}"
