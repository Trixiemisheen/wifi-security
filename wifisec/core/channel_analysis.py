"""Passive channel occupancy summaries from nearby Wi-Fi scan results."""
import re


def _band(network):
    frequency = str(network.get("Frequency", "")).strip()
    match = re.search(r"\d+(?:\.\d+)?", frequency)
    if match:
        value = float(match.group())
        mhz = value * 1000 if value < 100 else value
        if 2400 <= mhz < 2500:
            return "2.4 GHz"
        if 4900 <= mhz < 5925:
            return "5 GHz"
        if 5925 <= mhz <= 7125:
            return "6 GHz"

    try:
        channel = int(network.get("Channel"))
    except (TypeError, ValueError):
        return "Unknown band"
    if 1 <= channel <= 14:
        return "2.4 GHz (estimated)"
    if channel > 14:
        return "5/6 GHz (band unavailable)"
    return "Unknown band"


def analyze_channel_congestion(networks):
    """Summarize observed channel occupancy without claiming a full spectrum survey."""
    bands = {}
    for network in networks:
        try:
            channel = int(network.get("Channel"))
        except (TypeError, ValueError):
            continue
        if channel <= 0:
            continue
        band = _band(network)
        band_data = bands.setdefault(band, {})
        band_data[channel] = band_data.get(channel, 0) + 1

    results = []
    for band, channels in sorted(bands.items()):
        rows = [
            {"channel": channel, "networks": count}
            for channel, count in sorted(channels.items())
        ]
        if band.startswith("2.4 GHz"):
            candidates = {
                candidate: sum(
                    count
                    for observed, count in channels.items()
                    if abs(observed - candidate) <= 4
                )
                for candidate in (1, 6, 11)
            }
            recommended = min(candidates, key=lambda channel: (candidates[channel], channel))
            recommendation = (
                f"Channel {recommended} has the fewest nearby-channel observations "
                f"among 1, 6, and 11 (score {candidates[recommended]}). Verify your "
                "router's region and channel width before changing it."
            )
            for row in rows:
                row["overlap_score"] = sum(
                    count
                    for observed, count in channels.items()
                    if abs(observed - row["channel"]) <= 4
                )
        else:
            recommendation = (
                "Review the observed channel counts. The scan does not identify all "
                "available channels or the local regulatory plan."
            )
            for row in rows:
                row["overlap_score"] = None
        results.append({
            "band": band,
            "channels": rows,
            "recommendation": recommendation,
        })

    return {
        "network_count": len(networks),
        "bands": results,
        "note": (
            "Passive scan snapshot only: hidden networks, channel width, interference "
            "from non-Wi-Fi devices, and regional restrictions may affect results."
        ),
    }
