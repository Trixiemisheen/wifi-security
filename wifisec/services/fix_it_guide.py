"""Generate owner-focused Wi-Fi hardening checklists from scan observations."""
from wifisec.core.scanner import wps_state


def _classify(encryption):
    value = str(encryption or "").upper()
    if "WPA2" in value and "WPA3" in value:
        return "WPA3_TRANSITION"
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
    return "UNKNOWN"


def build_fix_it_guide(network):
    """Return practical manual steps without attempting to change network settings."""
    mode = _classify(network.get("Encryption"))
    if mode == "OPEN":
        priority = "High priority if you administer this network"
        summary = (
            "The scan reports no Wi-Fi encryption. Only make changes if this is "
            "your access point."
        )
        steps = [
            "In the router's official admin interface, choose WPA3-Personal if "
            "your devices support it; otherwise choose WPA2-Personal with AES/CCMP.",
            "Set a unique, long Wi-Fi passphrase. Do not include it in reports or "
            "share it in chat.",
        ]
    elif mode in ("WPA", "WEP"):
        priority = "High priority if you administer this network"
        summary = (
            f"The scan reports legacy {mode} protection, which should be replaced "
            "where possible."
        )
        steps = [
            "In the router's official admin interface, replace legacy protection "
            "with WPA3-Personal if supported, or WPA2-Personal with AES/CCMP.",
            "Set a unique, long Wi-Fi passphrase and reconnect your devices after "
            "saving the change.",
        ]
    elif mode == "WPA2":
        priority = "Good baseline; optional improvement"
        summary = (
            "WPA2 is widely supported. Check the router uses AES/CCMP, and consider "
            "WPA3 if your router and devices support it."
        )
        steps = [
            "Confirm the router is set to WPA2-Personal with AES/CCMP, not TKIP.",
            "If all important devices support it, consider a planned move to "
            "WPA3-Personal and test device reconnection.",
            "Use a unique, long Wi-Fi passphrase.",
        ]
    elif mode == "WPA3_TRANSITION":
        priority = "Compatibility mode; review if you administer this network"
        summary = (
            "The access point advertises both WPA2 and WPA3. This preserves "
            "compatibility, but a passive scan cannot identify which mode clients use."
        )
        steps = [
            "If every important device supports WPA3, consider changing the router "
            "to WPA3-Personal only; otherwise retain transition mode for compatibility.",
            "After any change, reconnect your own devices and verify their support.",
        ]
    elif mode == "WPA3":
        priority = "Strong baseline observed"
        summary = (
            "WPA3 was observed. A scan cannot verify the passphrase, firmware, or "
            "other router settings."
        )
        steps = [
            "Keep router firmware current using the manufacturer's official update "
            "process.",
            "Use a unique, long Wi-Fi passphrase.",
        ]
    else:
        priority = "Verify in your router settings"
        summary = (
            "The scan could not identify the security mode. Verify it directly in "
            "the admin interface of an access point you manage."
        )
        steps = [
            "If supported, choose WPA3-Personal; otherwise choose WPA2-Personal "
            "with AES/CCMP.",
            "Use a unique, long Wi-Fi passphrase and keep router firmware current.",
        ]

    wps = wps_state(network)
    if wps is True:
        priority = "High priority if you administer this network"
        summary = (
            "WPS is on for this network. WPS PIN mode is a known weak door "
            "into many routers, even with a strong passphrase. " + summary
        )
        steps = [
            "Sign in to the router's official admin page (often "
            "192.168.0.1 or 192.168.1.1; check the router label).",
            "Find the WPS setting -- commonly under Wireless > WPS "
            "(TP-Link, D-Link), Advanced > Wi-Fi Protected Setup "
            "(Netgear), or Wireless > WPS (Linksys).",
            "Turn WPS off completely: disable both PIN mode and the "
            "push-button method if they are listed separately.",
            "Save, let the router restart if it asks, then run another "
            "scan here and confirm the WPS flag is gone.",
        ] + steps
    elif wps is None:
        steps.append(
            "The scan could not tell whether WPS is on (the operating "
            "system did not expose it). Check the router admin page and "
            "disable WPS if you do not need it.")
    steps.extend([
        "For visitors or IoT devices, consider a guest network with client isolation "
        "if your router supports it.",
        "After changes, reconnect your own devices and run another scan to check "
        "the advertised security mode.",
    ])
    return {
        "mode": mode,
        "priority": priority,
        "summary": summary,
        "steps": steps,
    }
