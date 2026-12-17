"""Guest Wi-Fi QR codes (the WIFI: payload phones understand)."""
import io


def _escape(value):
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace(":", "\\:")
        .replace('"', '\\"')
    )


def wifi_qr_payload(ssid, password=None, security="WPA", hidden=False):
    """Build a WIFI: QR payload for joining a network."""
    ssid = str(ssid or "").strip()
    if not ssid:
        raise ValueError("A network name (SSID) is required.")
    if password:
        payload = f"WIFI:T:{security};S:{_escape(ssid)};P:{_escape(password)};"
    else:
        payload = f"WIFI:T:nopass;S:{_escape(ssid)};"
    if hidden:
        payload += "H:true;"
    return payload + ";"


def wifi_qr_png(ssid, password=None, security="WPA", hidden=False, scale=10):
    """Return PNG bytes for a guest Wi-Fi QR code."""
    import segno

    qr = segno.make(
        wifi_qr_payload(ssid, password, security=security, hidden=hidden),
        error="m",
    )
    buffer = io.BytesIO()
    qr.save(buffer, kind="png", scale=scale, border=2)
    return buffer.getvalue()
