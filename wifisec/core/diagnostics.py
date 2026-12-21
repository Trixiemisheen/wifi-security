"""Local Wi-Fi link and connectivity diagnostics using native OS tools."""
import ipaddress
import json
import os
import re
import subprocess

from wifisec.core.proc import run_hidden

IS_WINDOWS = os.name == "nt"
DNS_TEST_NAME = "example.com"
WINDOWS_IP_CONFIG_COMMAND = (
    "$ErrorActionPreference='Stop'; "
    "$items = Get-NetIPConfiguration | ForEach-Object { "
    "[pscustomobject]@{ "
    "InterfaceAlias=$_.InterfaceAlias; "
    "Gateway=(($_.IPv4DefaultGateway | ForEach-Object NextHop) -join ','); "
    "Dns=(($_.DNSServer.ServerAddresses) -join ',') "
    "} }; $items | ConvertTo-Json -Compress"
)


class DiagnosticsError(Exception):
    """Raised when a required system diagnostic cannot be completed."""


def _run(command, timeout=5):
    try:
        result = run_hidden(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise DiagnosticsError(f"{command[0]} timed out after {timeout} seconds.") from error
    except OSError as error:
        raise DiagnosticsError(f"Could not run {command[0]}: {error}") from error
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise DiagnosticsError(detail or f"{command[0]} exited with code {result.returncode}.")
    return result.stdout


def parse_windows_wireless(output, interface=None):
    interfaces = []
    current = None
    fields = {
        "name": "interface",
        "state": "connection",
        "ssid": "ssid",
        "bssid": "bssid",
        "radio type": "radio",
        "channel": "channel",
        "signal": "signal",
        "receive rate (mbps)": "receive_rate",
        "transmit rate (mbps)": "transmit_rate",
    }
    for line in output.splitlines():
        match = re.match(r"\s*Name\s*:\s*(.*)", line, re.IGNORECASE)
        if match:
            current = {"interface": match.group(1).strip()}
            interfaces.append(current)
            continue
        if current is None:
            continue
        match = re.match(r"\s*([^:]+)\s*:\s*(.*)", line)
        if not match:
            continue
        key = fields.get(match.group(1).strip().lower())
        if key:
            current[key] = match.group(2).strip()

    if not interfaces:
        raise DiagnosticsError("Windows did not report a Wi-Fi interface.")
    if interface:
        selected = next(
            (item for item in interfaces
             if item["interface"].casefold() == interface.casefold()),
            None,
        )
        if selected is None:
            raise DiagnosticsError(f"Wi-Fi interface '{interface}' was not reported.")
        return selected
    return next(
        (item for item in interfaces if item.get("connection", "").lower() == "connected"),
        interfaces[0],
    )


def parse_linux_wireless(output):
    if "not connected" in output.lower():
        return {"connection": "Not connected"}

    result = {"connection": "Connected"}
    patterns = {
        "bssid": r"Connected to\s+([0-9a-f:]{17})",
        "ssid": r"^\s*SSID:\s*(.+)$",
        "frequency_mhz": r"^\s*freq:\s*(\d+)",
        "signal": r"^\s*signal:\s*(-?\d+)\s*dBm",
        "receive_rate": r"^\s*rx bitrate:\s*(.+)$",
        "transmit_rate": r"^\s*tx bitrate:\s*(.+)$",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, output, re.IGNORECASE | re.MULTILINE)
        if match:
            result[key] = match.group(1).strip()
    frequency = result.get("frequency_mhz")
    if frequency:
        mhz = int(frequency)
        band = (
            "2.4 GHz" if 2400 <= mhz < 2500
            else "5 GHz" if 4900 <= mhz < 5925
            else "6 GHz" if 5925 <= mhz < 7125
            else "Unknown band"
        )
        result["band"] = band
    return result


def _windows_network_configuration(interface):
    output = _run([
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        WINDOWS_IP_CONFIG_COMMAND,
    ])
    try:
        configurations = json.loads(output) if output.strip() else []
    except json.JSONDecodeError as error:
        raise DiagnosticsError("Could not parse Windows IP configuration.") from error
    if isinstance(configurations, dict):
        configurations = [configurations]
    if not isinstance(configurations, list):
        raise DiagnosticsError("Windows returned an invalid IP configuration.")
    selected = next(
        (item for item in configurations
         if str(item.get("InterfaceAlias", "")).casefold() == interface.casefold()),
        None,
    )
    if selected is None:
        raise DiagnosticsError(f"No IP configuration found for '{interface}'.")
    gateway = str(selected.get("Gateway") or "").split(",")[0].strip() or None
    dns_servers = [
        address.strip()
        for address in str(selected.get("Dns") or "").split(",")
        if address.strip()
    ]
    return gateway, dns_servers


def _linux_network_configuration(interface):
    output = _run(["ip", "-j", "route", "show", "default", "dev", interface])
    try:
        routes = json.loads(output)
    except json.JSONDecodeError as error:
        raise DiagnosticsError("Could not parse the default route.") from error
    gateway = next(
        (route.get("gateway") for route in routes if route.get("gateway")),
        None,
    )

    dns_servers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as resolv_conf:
            for line in resolv_conf:
                match = re.match(r"\s*nameserver\s+(\S+)", line)
                if match:
                    dns_servers.append(match.group(1))
    except OSError as error:
        raise DiagnosticsError(f"Could not read DNS configuration: {error}") from error
    return gateway, dns_servers


def _check_gateway(gateway):
    if not gateway:
        return "Unavailable (no default gateway reported)"
    try:
        address = str(ipaddress.ip_address(gateway))
    except ValueError:
        return "Unavailable (invalid gateway address)"
    command = (
        ["ping", "-n", "1", "-w", "1500", address]
        if IS_WINDOWS
        else ["ping", "-c", "1", "-W", "2", address]
    )
    try:
        _run(command, timeout=4)
    except DiagnosticsError as error:
        return f"Unreachable or unavailable: {error}"
    return "Reachable"


def _check_name_resolution(dns_servers):
    if not dns_servers:
        return "Not tested (no DNS servers reported)"
    command = (
        ["nslookup", "-timeout=3", "-retry=1", DNS_TEST_NAME]
        if IS_WINDOWS
        else ["getent", "ahosts", DNS_TEST_NAME]
    )
    try:
        output = _run(command, timeout=6)
    except DiagnosticsError as error:
        return f"Lookup failed or unavailable: {error}"
    if not output.strip():
        return "Lookup returned no addresses"
    if any(
        phrase in output.casefold()
        for phrase in ("can't find", "non-existent", "server failed", "nxdomain")
    ):
        return "Lookup failed"
    if IS_WINDOWS and not re.search(
        rf"^\s*Name:\s*{re.escape(DNS_TEST_NAME)}\s*$",
        output,
        re.IGNORECASE | re.MULTILINE,
    ):
        return "Lookup failed"
    return f"{DNS_TEST_NAME} resolved"


def read_wireless_link(interface):
    """Read the selected interface's current association and signal details."""
    if not interface:
        raise DiagnosticsError("Select a Wi-Fi interface before reading link status.")
    if IS_WINDOWS:
        return parse_windows_wireless(
            _run(["netsh", "wlan", "show", "interfaces"]),
            interface,
        )
    return parse_linux_wireless(_run(["iw", "dev", interface, "link"]))


def run_connection_diagnostics(interface):
    """Collect link details and test the selected interface's gateway and DNS."""
    if not interface:
        raise DiagnosticsError("Select a Wi-Fi interface before running diagnostics.")

    issues = []
    try:
        wireless = read_wireless_link(interface)
    except DiagnosticsError as error:
        wireless = {"connection": "Unavailable"}
        issues.append(str(error))

    try:
        if IS_WINDOWS:
            gateway, dns_servers = _windows_network_configuration(interface)
        else:
            gateway, dns_servers = _linux_network_configuration(interface)
    except DiagnosticsError as error:
        gateway, dns_servers = None, []
        issues.append(str(error))

    return {
        "interface": interface,
        "wireless": wireless,
        "gateway": gateway or "Not reported",
        "gateway_check": _check_gateway(gateway),
        "dns_servers": dns_servers,
        "dns_check": _check_name_resolution(dns_servers),
        "issues": issues,
    }


def default_gateway(interface=None):
    """Return the default gateway for an interface, or None. Read-only."""
    if not interface:
        return None
    try:
        if IS_WINDOWS:
            gateway, _dns = _windows_network_configuration(interface)
        else:
            gateway, _dns = _linux_network_configuration(interface)
    except DiagnosticsError:
        return None
    try:
        return str(ipaddress.ip_address(gateway)) if gateway else None
    except ValueError:
        return None
