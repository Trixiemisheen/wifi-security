"""Build a privacy-conscious overview from a local Wi-Fi health check."""
import re
from datetime import datetime

from wifisec.core import adapter_capabilities, channel_analysis, diagnostics, scanner
from wifisec.core.config import TOOL_NAME, TOOL_VERSION


def _signal_quality(network):
    value = network.get("Quality(%)")
    try:
        quality = int(str(value).rstrip("%"))
    except (TypeError, ValueError):
        return None
    return max(0, min(100, quality))


def _security_counts(networks):
    counts = {
        "WPA3": 0,
        "WPA2/WPA3 transition": 0,
        "WPA2": 0,
        "Legacy WPA/WEP": 0,
        "Open": 0,
        "Unknown": 0,
    }
    for network in networks:
        encryption = str(network.get("Encryption") or "").upper()
        if "WPA2" in encryption and "WPA3" in encryption:
            category = "WPA2/WPA3 transition"
        elif "WPA3" in encryption:
            category = "WPA3"
        elif "WPA2" in encryption:
            category = "WPA2"
        elif "WPA" in encryption or "WEP" in encryption:
            category = "Legacy WPA/WEP"
        elif encryption in {"OPEN", "NONE"}:
            category = "Open"
        else:
            category = "Unknown"
        counts[category] += 1
    return counts


def _safe_gateway_check(value):
    value = str(value or "").casefold()
    if value == "reachable":
        return "Reachable"
    if "unreachable" in value:
        return "Unreachable or unavailable"
    if "unavailable" in value:
        return "Unavailable"
    return "Not tested"


def _safe_dns_check(value):
    value = str(value or "").casefold()
    if "example.com resolved" in value:
        return "example.com resolved"
    if "not tested" in value:
        return "Not tested"
    if "failed" in value or "no addresses" in value:
        return "Lookup failed or unavailable"
    return "Not tested"


def _safe_link_state(value):
    value = str(value or "").strip().casefold()
    if value == "connected":
        return "Connected"
    if value in {"not connected", "disconnected", "down"}:
        return "Not connected"
    return "Unavailable"


def _safe_signal_display(value):
    match = re.fullmatch(
        r"\s*(-?\d+(?:\.\d+)?)\s*(dBm|%)\s*",
        str(value or ""),
        re.I,
    )
    if not match:
        return "Not reported"
    if match.group(2).casefold() == "dbm":
        return f"{match.group(1)} dBm"
    return f"{match.group(1)}%"


def build_wifi_health_snapshot(
    networks,
    diagnostics_result=None,
    channel_result=None,
):
    """Return a short health summary without network or address identifiers."""
    diagnostics_result = diagnostics_result or {}
    wireless = diagnostics_result.get("wireless", {})
    channel_result = channel_result or channel_analysis.analyze_channel_congestion(
        networks
    )
    counts = _security_counts(networks)
    connection = _safe_link_state(wireless.get("connection"))
    signal = _safe_signal_display(wireless.get("signal"))
    band = str(wireless.get("band") or "")
    if band not in {"2.4 GHz", "5 GHz", "6 GHz"}:
        band = ""
    channel = str(wireless.get("channel") or "")
    if not re.fullmatch(r"\d{1,3}", channel):
        channel = ""

    channel_advice = (
        channel_result["bands"][0]["recommendation"]
        if channel_result.get("bands")
        else "No usable channel data was reported."
    )
    recommendations = []
    if connection == "Not connected":
        recommendations.append(
            "Connect to the Wi-Fi network you want to check, then run this again."
        )
    elif connection == "Unavailable":
        recommendations.append(
            "Current link details were unavailable; open Connection Diagnostics "
            "for a focused check."
        )
    if counts["Open"] or counts["Legacy WPA/WEP"]:
        recommendations.append(
            f"The nearby scan observed {counts['Open']} open and "
            f"{counts['Legacy WPA/WEP']} legacy-security network(s). Only review "
            "networks you administer."
        )
    gateway = _safe_gateway_check(diagnostics_result.get("gateway_check"))
    if gateway == "Unreachable or unavailable":
        recommendations.append(
            "The gateway did not respond. Some routers block ping, so confirm the "
            "connection in Connection Diagnostics before changing settings."
        )
    dns = _safe_dns_check(diagnostics_result.get("dns_check"))
    if dns == "Lookup failed or unavailable":
        recommendations.append(
            "The DNS check did not resolve its test name; local policy or a "
            "temporary network issue may affect this result."
        )
    if not recommendations:
        recommendations.append(
            "No additional action was suggested by this snapshot; it is not a full "
            "router configuration audit."
        )

    link_details = [signal]
    if band:
        link_details.append(band)
    if channel:
        link_details.append(f"channel {channel}")
    return {
        "connection": connection,
        "link_details": " / ".join(link_details),
        "nearby_count": len(networks),
        "open_count": counts["Open"],
        "legacy_count": counts["Legacy WPA/WEP"],
        "gateway": gateway,
        "dns": dns,
        "channel_advice": channel_advice,
        "recommendations": recommendations,
    }


def build_wifi_health_report(
    networks,
    diagnostics_result=None,
    diagnostics_error=None,
    capabilities=None,
    capabilities_error=None,
    channel_result=None,
    generated_at=None,
):
    """Return a report without SSIDs, BSSIDs, gateway addresses, or DNS IPs."""
    diagnostics_result = diagnostics_result or {}
    capabilities = capabilities or {}
    channel_result = channel_result or channel_analysis.analyze_channel_congestion(
        networks
    )
    generated_at = generated_at or datetime.now().astimezone()
    lines = [
        f"{TOOL_NAME} {TOOL_VERSION} - Wi-Fi Health Report",
        "=" * 48,
        f"Generated: {generated_at.isoformat(timespec='seconds')}",
        "",
        "This report summarizes a local, passive Wi-Fi scan and read-only checks.",
        "Network names, BSSIDs, gateway addresses, and DNS server addresses are omitted.",
        "",
        "NEARBY NETWORK SUMMARY",
        f"Observed access points: {len(networks)}",
    ]

    qualities = [
        quality for network in networks
        if (quality := _signal_quality(network)) is not None
    ]
    if qualities:
        average = round(sum(qualities) / len(qualities))
        lines.append(f"Average reported signal quality: {average}%")
        if average < 40:
            lines.append(
                "Signal note: the observed average is low; distance, walls, "
                "interference, and adapter placement may affect it."
            )
    else:
        lines.append("Signal quality: Not reported by the scan.")

    lines.append("Observed security modes:")
    for mode, count in _security_counts(networks).items():
        lines.append(f"  {mode}: {count}")
    if not networks:
        lines.append("No access points were reported by this scan.")

    lines.extend(["", "CURRENT CONNECTION"])
    wireless = diagnostics_result.get("wireless", {})
    if wireless:
        for label, key in (
            ("Link status", "connection"),
            ("Signal", "signal"),
            ("Radio", "radio"),
            ("Band", "band"),
            ("Channel", "channel"),
            ("Receive rate", "receive_rate"),
            ("Transmit rate", "transmit_rate"),
        ):
            value = wireless.get(key)
            if value:
                lines.append(f"{label}: {value}")
        issue_count = len(diagnostics_result.get("issues", []))
        if issue_count:
            lines.append(f"Connection check warnings: {issue_count}")
    else:
        reason = f" ({diagnostics_error})" if diagnostics_error else ""
        lines.append(f"Connection details: Not available{reason}.")
    if diagnostics_result:
        lines.append(
            "Gateway check: "
            f"{_safe_gateway_check(diagnostics_result.get('gateway_check'))}"
        )
        lines.append(
            f"DNS check: {_safe_dns_check(diagnostics_result.get('dns_check'))}"
        )
    else:
        lines.append("Gateway and DNS checks: Not available.")

    lines.extend(["", "ADAPTER CAPABILITIES"])
    if capabilities:
        for label, key in (
            ("Standards", "standards"),
            ("Bands", "bands"),
            ("Reported security modes", "security"),
        ):
            values = capabilities.get(key) or []
            lines.append(f"{label}: {', '.join(map(str, values)) or 'Not reported'}")
    else:
        reason = f" ({capabilities_error})" if capabilities_error else ""
        lines.append(f"Adapter capabilities: Not available{reason}.")

    lines.extend(["", "CHANNEL OBSERVATIONS"])
    if channel_result.get("bands"):
        for band in channel_result["bands"]:
            lines.append(f"{band['band']}: {band['recommendation']}")
    else:
        lines.append("No usable channel data was reported.")
    lines.append(channel_result.get("note", ""))

    lines.extend(["", "SUGGESTED NEXT STEPS"])
    recommendations = []
    counts = _security_counts(networks)
    if counts["Open"]:
        recommendations.append(
            "If you administer an observed open network, configure WPA2-AES or WPA3."
        )
    if counts["Legacy WPA/WEP"]:
        recommendations.append(
            "If you administer a network using legacy WPA/WEP, upgrade its security "
            "mode and keep router firmware current."
        )
    if qualities and sum(qualities) / len(qualities) < 40:
        recommendations.append(
            "Check signal near the access point and review local placement or "
            "interference before changing router settings."
        )
    if _safe_gateway_check(diagnostics_result.get("gateway_check")) != "Reachable":
        recommendations.append(
            "Review the local connection and gateway status; a single check may be "
            "affected by firewall or sleep settings."
        )
    if _safe_dns_check(diagnostics_result.get("dns_check")) != "example.com resolved":
        recommendations.append(
            "Review DNS availability; the lookup check may be blocked by local policy."
        )
    if not networks:
        recommendations.append(
            "Check that the Wi-Fi adapter is enabled and scan again within range "
            "of the access points you want to assess."
        )
    if not recommendations:
        recommendations.append(
            "Keep router firmware current and rerun diagnostics if the connection "
            "becomes unstable."
        )
    lines.extend(f"- {item}" for item in recommendations)
    lines.extend([
        "",
        "This snapshot may include networks that are not yours. It is not a full "
        "spectrum survey or a verification of router configuration.",
        "",
    ])
    return "\n".join(lines)


def _collect_wifi_health_data(interface, include_capabilities):
    networks = scanner.security_assessment(scanner.scan_wifi(interface))
    channel_result = channel_analysis.analyze_channel_congestion(networks)
    diagnostics_result = None
    capabilities = None
    diagnostics_error = None
    capabilities_error = None
    if interface:
        try:
            diagnostics_result = diagnostics.run_connection_diagnostics(interface)
        except diagnostics.DiagnosticsError as error:
            diagnostics_error = type(error).__name__
        if include_capabilities:
            try:
                capabilities = adapter_capabilities.get_adapter_capabilities(interface)
            except adapter_capabilities.AdapterCapabilitiesError as error:
                capabilities_error = type(error).__name__
    return {
        "networks": networks,
        "diagnostics_result": diagnostics_result,
        "diagnostics_error": diagnostics_error,
        "capabilities": capabilities,
        "capabilities_error": capabilities_error,
        "channel_result": channel_result,
    }


def collect_wifi_health_report(interface=None):
    """Collect a fresh scan and available read-only adapter/connection details."""
    data = _collect_wifi_health_data(interface, include_capabilities=True)
    return build_wifi_health_report(**data)


def collect_wifi_health_snapshot(interface=None):
    """Collect a concise, identifier-free Wi-Fi health snapshot."""
    data = _collect_wifi_health_data(interface, include_capabilities=False)
    return build_wifi_health_snapshot(
        data["networks"],
        diagnostics_result=data["diagnostics_result"],
        channel_result=data["channel_result"],
    )
