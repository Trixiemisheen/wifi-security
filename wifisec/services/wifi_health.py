"""Build a privacy-conscious overview from a local Wi-Fi health check."""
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


def collect_wifi_health_report(interface=None):
    """Collect a fresh scan and available read-only adapter/connection details."""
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
        try:
            capabilities = adapter_capabilities.get_adapter_capabilities(interface)
        except adapter_capabilities.AdapterCapabilitiesError as error:
            capabilities_error = type(error).__name__
    return build_wifi_health_report(
        networks,
        diagnostics_result=diagnostics_result,
        diagnostics_error=diagnostics_error,
        capabilities=capabilities,
        capabilities_error=capabilities_error,
        channel_result=channel_result,
    )
