"""Build a privacy-conscious overview from a local Wi-Fi health check."""
import re
import statistics
import time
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


def _wps_counts(networks):
    counts = {"on": 0, "off": 0, "unknown": 0}
    for network in networks:
        state = scanner.wps_state(network)
        counts["on" if state is True else "off" if state is False
               else "unknown"] += 1
    return counts


def _own_network_wps_on(networks, wireless):
    """True only when the connected AP itself is confirmed WPS-on.

    Matches by BSSID when available, else SSID. Returns a bool only --
    identifiers never leave this helper.
    """
    bssid = str((wireless or {}).get("bssid") or "").strip().upper()
    ssid = str((wireless or {}).get("ssid") or "").strip()
    for network in networks:
        if scanner.wps_state(network) is not True:
            continue
        if bssid and str(network.get("BSSID") or "").strip().upper() == bssid:
            return True
        if not bssid and ssid and str(network.get("ESSID") or "").strip() == ssid:
            return True
    return False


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
    wps = _wps_counts(networks)
    recommendations = []
    if _own_network_wps_on(networks, wireless):
        recommendations.append(
            "HEADLINE: your connected network has WPS on. WPS PIN mode is a "
            "known weak door into many routers; disable WPS in your router "
            "admin page (see the Fix-It Guide).")
    elif wps["on"]:
        recommendations.append(
            f"WPS is on for {wps['on']} nearby network(s). Only review "
            "networks you administer; disable WPS there if you do not need it.")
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
        "wps_on_count": wps["on"],
        "wps_unknown_count": wps["unknown"],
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
    extended=None,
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
    wps = _wps_counts(networks)
    lines.append(
        f"WPS: on for {wps['on']}, off for {wps['off']}, "
        f"unknown for {wps['unknown']} network(s).")
    if wps["unknown"]:
        lines.append(
            "WPS unknown means the operating system's scan did not expose "
            "it; it is never guessed. Check the router admin page to verify.")
    if not networks:
        lines.append("No access points were reported by this scan.")

    lines.extend(["", "CURRENT CONNECTION"])
    wireless = diagnostics_result.get("wireless", {})
    if _own_network_wps_on(networks, wireless):
        lines.append(
            "HEADLINE: your connected network has WPS on. Disable WPS "
            "(PIN and push-button) in your router admin page; see the "
            "Fix-It Guide for steps.")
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

    if extended:
        lines.extend(["", "EXTENDED SURVEY"])
        lines.extend(_extended_survey_lines(extended))

    lines.extend(["", "SUGGESTED NEXT STEPS"])
    recommendations = []
    counts = _security_counts(networks)
    if wps["on"]:
        recommendations.append(
            "Disable WPS on any network you administer where it is on; WPS "
            "PIN mode can be brute-forced on many routers."
        )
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
    if extended:
        closing = (
            "This extended survey measured Wi-Fi networks repeatedly over "
            f"{extended.get('duration_seconds', 0)} seconds "
            f"({extended.get('scan_count', 0)} scans) and may include networks "
            "that are not yours. A standard Wi-Fi adapter cannot measure the "
            "full radio spectrum: non-Wi-Fi interference needs dedicated "
            "spectrum-analyser hardware, and verifying router configuration "
            "requires signing in to the router itself."
        )
    else:
        closing = (
            "This snapshot may include networks that are not yours. Run the "
            "Extended Survey for repeated scans over time; even then, true "
            "radio-spectrum analysis needs analyser hardware and router "
            "configuration can only be verified in the router admin page."
        )
    lines.extend(["", closing, ""])
    return "\n".join(lines)


def _ap_key(network):
    bssid = str(network.get("BSSID") or "").strip().upper()
    if bssid:
        return bssid
    return f"{network.get('ESSID', '')}|{network.get('Channel', '')}"


def aggregate_extended_survey(samples, duration_seconds=None):
    """Aggregate repeated scans into stability/congestion facts (no SSIDs).

    Each sample: {"offset_seconds": float, "networks": [...],
    "link": {"bssid", "signal", "channel", "band"} (optional),
    "gateway_check": str (optional)}.
    """
    samples = list(samples or [])
    offsets = [float(sample.get("offset_seconds") or 0) for sample in samples]
    duration = duration_seconds
    if duration is None:
        duration = round(max(offsets) - min(offsets)) if len(offsets) > 1 else 0
    unique_aps = {}
    security_by_ap = {}
    security_changes = 0
    band_counts = {}
    channel_peaks = {}
    for sample in samples:
        networks = sample.get("networks") or []
        for network in networks:
            key = _ap_key(network)
            unique_aps[key] = network
            security = str(network.get("Encryption") or "Unknown")
            if key in security_by_ap and security_by_ap[key] != security:
                security_changes += 1
            security_by_ap[key] = security
        result = channel_analysis.analyze_channel_congestion(networks)
        for band in result.get("bands", []):
            band_counts.setdefault(band["band"], []).append(
                sum(row["networks"] for row in band["channels"]))
            for row in band["channels"]:
                peak_key = (band["band"], row["channel"])
                channel_peaks[peak_key] = max(
                    channel_peaks.get(peak_key, 0), row["networks"])
    # Current-link stability + roaming from link samples.
    link_bssids = []
    link_signals = []
    for sample in samples:
        link = sample.get("link") or {}
        bssid = str(link.get("bssid") or "").strip().upper()
        if bssid and (not link_bssids or link_bssids[-1] != bssid):
            link_bssids.append(bssid)
        match = re.search(r"-?\d+(?:\.\d+)?", str(link.get("signal") or ""))
        if match:
            link_signals.append(float(match.group()))
    gateway_checks = [str(sample.get("gateway_check") or "") for sample in samples]
    gateway_tested = [check for check in gateway_checks if check]
    return {
        "duration_seconds": int(duration),
        "scan_count": len(samples),
        "unique_access_points": len(unique_aps),
        "bands": {
            band: {
                "average_networks": round(statistics.fmean(counts), 1),
                "peak_networks": max(counts),
            }
            for band, counts in sorted(band_counts.items())
        },
        "busiest_channels": [
            {"band": band, "channel": channel, "peak_networks": peak}
            for (band, channel), peak in sorted(
                channel_peaks.items(), key=lambda item: -item[1])[:5]
        ],
        "security_changes": security_changes,
        "roaming_events": max(0, len(link_bssids) - 1),
        "link_signal": {
            "samples": len(link_signals),
            "average": round(statistics.fmean(link_signals), 1) if link_signals else None,
            "minimum": min(link_signals) if link_signals else None,
            "maximum": max(link_signals) if link_signals else None,
            "spread": (
                round(max(link_signals) - min(link_signals), 1)
                if link_signals else None
            ),
        },
        "gateway": {
            "tested": len(gateway_tested),
            "reachable": sum(
                1 for check in gateway_tested
                if _safe_gateway_check(check) == "Reachable"),
        },
    }


def _extended_survey_lines(extended):
    lines = [
        f"Measured over {extended.get('duration_seconds', 0)} seconds "
        f"across {extended.get('scan_count', 0)} scans.",
        f"Unique access points observed: {extended.get('unique_access_points', 0)}",
    ]
    for band, facts in (extended.get("bands") or {}).items():
        lines.append(
            f"{band}: average {facts['average_networks']} network(s) per scan, "
            f"peak {facts['peak_networks']}.")
    for row in extended.get("busiest_channels") or []:
        lines.append(
            f"Busiest observed: {row['band']} channel {row['channel']} "
            f"(peak {row['peak_networks']} network(s)).")
    signal = extended.get("link_signal") or {}
    if signal.get("samples"):
        lines.append(
            f"Current-link signal over {signal['samples']} sample(s): "
            f"average {signal['average']}, range {signal['minimum']} to "
            f"{signal['maximum']} (spread {signal['spread']}).")
    lines.append(f"Roaming/AP changes on the current link: "
                 f"{extended.get('roaming_events', 0)}")
    lines.append(f"Observed security-mode changes: "
                 f"{extended.get('security_changes', 0)}")
    gateway = extended.get("gateway") or {}
    if gateway.get("tested"):
        lines.append(
            f"Gateway reachable in {gateway['reachable']} of "
            f"{gateway['tested']} check(s).")
    return lines


def collect_extended_survey(interface, duration_seconds=60, interval_seconds=10,
                            cancel_check=None, progress_callback=None,
                            scan_fn=None, link_fn=None, gateway_fn=None,
                            sleep_fn=None):
    """Repeated passive scans for a bounded, cancellable period.

    Short default (60s) suits the UI; callers may configure up to 10 min.
    Returns (aggregate, last_networks). Identifiers stay in memory only;
    the aggregate/report contain none.
    """
    duration = max(0, min(600, int(duration_seconds)))
    interval = max(1, min(60, int(interval_seconds)))
    scan = scan_fn or (lambda: scanner.security_assessment(
        scanner.scan_wifi(interface)))
    sleep = sleep_fn or time.sleep
    samples = []
    last_networks = []
    started = time.monotonic()
    while True:
        offset = time.monotonic() - started
        networks = scan()
        last_networks = networks
        sample = {"offset_seconds": offset, "networks": networks}
        if link_fn is not None:
            try:
                sample["link"] = link_fn()
            except Exception:  # link detail is best-effort during a survey
                sample["link"] = {}
        if gateway_fn is not None:
            try:
                sample["gateway_check"] = gateway_fn()
            except Exception:
                sample["gateway_check"] = ""
        samples.append(sample)
        elapsed = time.monotonic() - started
        if progress_callback:
            progress_callback(min(elapsed, duration), duration, len(samples))
        if elapsed >= duration or (cancel_check and cancel_check()):
            break
        sleep(min(interval, max(0.0, duration - elapsed)))
        if cancel_check and cancel_check():
            break
    measured = round(time.monotonic() - started)
    return aggregate_extended_survey(samples, duration_seconds=measured), last_networks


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


def collect_wifi_health_report(interface=None, extended_seconds=0,
                               cancel_check=None, progress_callback=None):
    """Collect a fresh scan and available read-only adapter/connection details.

    With ``extended_seconds`` > 0, run the cancellable Extended Survey
    (repeated scans) and include its aggregate in the report.
    """
    if extended_seconds:
        def _link():
            return diagnostics.read_wireless_link(interface)

        def _gateway():
            gateway = diagnostics.default_gateway(interface)
            return diagnostics._check_gateway(gateway)

        extended, networks = collect_extended_survey(
            interface, duration_seconds=extended_seconds,
            cancel_check=cancel_check, progress_callback=progress_callback,
            link_fn=_link if interface else None,
            gateway_fn=_gateway if interface else None,
        )
        data = _collect_wifi_health_data(interface, include_capabilities=True)
        data["networks"] = networks or data["networks"]
        return build_wifi_health_report(**data, extended=extended)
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
