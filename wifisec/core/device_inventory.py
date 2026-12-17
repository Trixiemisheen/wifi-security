"""Read-only inventory of hosts already present in the local neighbor cache."""
import ipaddress
import json
import os
import re
import subprocess

from wifisec.core.mac_vendor import vendor_for_mac
from wifisec.core.proc import run_hidden

IS_WINDOWS = os.name == "nt"
WINDOWS_COMMAND_TIMEOUT = 30
WINDOWS_NEIGHBOR_COMMAND = (
    "$ErrorActionPreference='Stop'; "
    "Get-NetNeighbor | Select-Object IPAddress,LinkLayerAddress,InterfaceAlias,State "
    "| ConvertTo-Json -Compress"
)
MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


class DeviceInventoryError(Exception):
    """Raised when the OS neighbor cache cannot be read."""


def _run(command):
    try:
        result = run_hidden(
            command,
            capture_output=True,
            text=True,
            encoding="mbcs" if IS_WINDOWS else "utf-8",
            errors="replace",
            timeout=WINDOWS_COMMAND_TIMEOUT if IS_WINDOWS else 10,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise DeviceInventoryError("Reading the local neighbor cache timed out.") from error
    except OSError as error:
        raise DeviceInventoryError(f"Could not read the local neighbor cache: {error}") from error
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise DeviceInventoryError(
            detail or f"Neighbor-cache command exited with code {result.returncode}."
        )
    return result.stdout


def _is_usable_mac(value):
    mac = str(value or "").strip()
    if not MAC_PATTERN.fullmatch(mac):
        return False
    first_octet = int(re.split("[:-]", mac)[0], 16)
    return first_octet & 1 == 0 and first_octet != 0


def _normalize_neighbor(address, mac, interface, state):
    address = str(address or "").strip()
    try:
        parsed_address = ipaddress.ip_address(address)
    except ValueError:
        return None
    if parsed_address.is_unspecified or parsed_address.is_multicast:
        return None
    mac = str(mac or "").strip().replace("-", ":").upper()
    if not _is_usable_mac(mac):
        return None
    if isinstance(state, list):
        state = state[0] if state else "Unknown"
    state = str(state or "Unknown").strip()
    if state.casefold() in {"failed", "incomplete", "unreachable"}:
        return None
    return {
        "ip": str(parsed_address),
        "mac": mac,
        "vendor": vendor_for_mac(mac) or "Unknown",
        "interface": str(interface or "Unknown").strip(),
        "state": state,
    }


def _read_windows_neighbors():
    output = _run([
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        WINDOWS_NEIGHBOR_COMMAND,
    ])
    try:
        rows = json.loads(output) if output.strip() else []
    except json.JSONDecodeError as error:
        raise DeviceInventoryError("Windows returned invalid neighbor-cache data.") from error
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        raise DeviceInventoryError("Windows returned an unexpected neighbor-cache format.")
    return [
        row
        for item in rows
        if (
            row := _normalize_neighbor(
                item.get("IPAddress"),
                item.get("LinkLayerAddress"),
                item.get("InterfaceAlias"),
                item.get("State"),
            )
        )
    ]


def _read_linux_neighbors():
    output = _run(["ip", "-j", "neigh", "show"])
    try:
        rows = json.loads(output) if output.strip() else []
    except json.JSONDecodeError as error:
        raise DeviceInventoryError("Linux returned invalid neighbor-cache data.") from error
    if not isinstance(rows, list):
        raise DeviceInventoryError("Linux returned an unexpected neighbor-cache format.")
    return [
        row
        for item in rows
        if (
            row := _normalize_neighbor(
                item.get("dst"),
                item.get("lladdr"),
                item.get("dev"),
                item.get("state"),
            )
        )
    ]


def list_local_neighbors():
    """Return valid unicast neighbors already cached by the local OS."""
    rows = _read_windows_neighbors() if IS_WINDOWS else _read_linux_neighbors()
    return sorted(rows, key=lambda row: (row["interface"].casefold(), row["ip"]))
