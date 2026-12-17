"""Offline MAC vendor lookup using the Wireshark OUI database (via manuf)."""

_parser = None
_parser_failed = False


def _get_parser():
    global _parser, _parser_failed
    if _parser is None and not _parser_failed:
        try:
            from manuf import manuf

            _parser = manuf.MacParser()
        except Exception:  # pragma: no cover - missing/broken optional data
            _parser_failed = True
    return _parser


def vendor_for_mac(mac):
    """Return the registered vendor for a MAC address, or None.

    Locally administered (randomised) addresses are not registered to a
    vendor, so they are reported as such instead of guessing.
    """
    cleaned = str(mac or "").strip().replace("-", ":").upper()
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    try:
        first_octet = int(parts[0], 16)
        for part in parts:
            int(part, 16)
    except ValueError:
        return None
    if first_octet & 0b10:
        return "Randomised MAC"
    parser = _get_parser()
    if parser is None:
        return None
    try:
        return parser.get_manuf_long(cleaned) or parser.get_manuf(cleaned)
    except Exception:  # pragma: no cover - defensive against bad data
        return None
