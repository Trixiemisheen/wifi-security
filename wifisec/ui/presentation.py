"""Small visual helpers shared by pages: signal bars and status colours."""

# Colours chosen to read on both the dark themes and the light theme.
GOOD = "#2ea87a"
WARN = "#d9930d"
BAD = "#e05260"
NEUTRAL = "#8a9ba5"


def signal_bars(quality):
    """Return a four-bar signal glyph for a 0-100 quality value."""
    try:
        quality = float(str(quality).rstrip("%"))
    except (TypeError, ValueError):
        return "----"
    quality = max(0.0, min(100.0, quality))
    filled = 0 if quality == 0 else min(4, int(quality // 25) + 1)
    bars = "▂▄▆█"
    return "".join(bars[i] if i < filled else "▁" for i in range(4))


def security_colour(value):
    """Colour for an encryption / security-level label."""
    text = str(value or "").upper()
    if "WPA3" in text or "STRONG" in text or "EXCELLENT" in text:
        return GOOD
    if "WPA2" in text or "MODERATE" in text or "GOOD" in text:
        return GOOD if "WPA2" in text else WARN
    if "WEP" in text or "OPEN" in text or "WEAK" in text or "NONE" in text:
        return BAD
    if "WPA" in text or "FAIR" in text:
        return WARN
    return NEUTRAL


def event_colour(kind):
    """Colour for a scan-journal change kind."""
    return {
        "possible_rogue_ap": BAD,
        "evil_twin_watch": WARN,
        "security_downgrade": BAD,
        "security_change": WARN,
        "new": WARN,
        "channel_change": NEUTRAL,
        "not_seen": NEUTRAL,
    }.get(kind, NEUTRAL)
