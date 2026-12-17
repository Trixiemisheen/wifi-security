"""Read-only Wi-Fi adapter capability collection for Windows and Linux."""
import os
import re
import subprocess

from wifisec.core.proc import run_hidden

IS_WINDOWS = os.name == "nt"
WINDOWS_DRIVER_FIELDS = {
    "interface name": "interface",
    "nom de l'interface": "interface",
    "nom de l’interface": "interface",
    "driver": "driver",
    "pilote": "driver",
    "vendor": "vendor",
    "fournisseur": "vendor",
    "provider": "provider",
    "date": "driver_date",
    "version": "driver_version",
    "radio types supported": "standards",
    "types de radio pris en charge": "standards",
    "number of supported bands": "band_count",
    "nombre de bandes prises en charge": "band_count",
    "authentication and cipher supported in infrastructure mode": "security",
    "authentification et chiffrement pris en charge en mode infrastructure": "security",
}


class AdapterCapabilitiesError(Exception):
    """Raised when adapter capabilities cannot be collected."""


def _run(command, timeout=10):
    try:
        result = run_hidden(
            command,
            capture_output=True,
            text=True,
            encoding="mbcs" if IS_WINDOWS else "utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise AdapterCapabilitiesError(
            f"{command[0]} timed out while reading adapter capabilities."
        ) from error
    except OSError as error:
        raise AdapterCapabilitiesError(f"Could not run {command[0]}: {error}") from error
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise AdapterCapabilitiesError(
            detail or f"{command[0]} exited with code {result.returncode}."
        )
    return result.stdout


def _empty_windows_details():
    return {
        "interface": None,
        "driver": None,
        "vendor": None,
        "provider": None,
        "driver_date": None,
        "driver_version": None,
        "standards": [],
        "bands": [],
        "security": [],
    }


def parse_windows_driver_output(output, interface=None):
    details = _empty_windows_details()
    blocks = []
    collecting = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        match = re.match(r"([^:]+)\s*:\s*(.*)$", line)
        if match:
            label = match.group(1).strip().casefold()
            key = WINDOWS_DRIVER_FIELDS.get(label)
            if key:
                if key == "interface" and any(
                    value
                    for field, value in details.items()
                    if field != "interface"
                ):
                    blocks.append(details)
                    details = _empty_windows_details()
                collecting = key if key in {"bands", "security"} else None
                value = match.group(2).strip()
                if key == "standards" and value:
                    standards = []
                    for standard in re.split(r"[\s,/]+", value):
                        if standard.startswith("802.11"):
                            standards.append(standard)
                        elif standards and standard.isalpha():
                            standards.append(f"802.11{standard}")
                    details[key] = standards or value.split()
                elif key == "band_count":
                    collecting = "bands"
                elif key == "security":
                    collecting = "security"
                elif value:
                    details[key] = value
                continue
            if collecting:
                collecting = None
        if collecting == "bands" and line:
            band = re.search(r"\b(2\.4|5|6)\s*GHz\b", line, re.IGNORECASE)
            if band:
                details["bands"].append(f"{band.group(1)} GHz")
        elif collecting == "security" and line:
            details["security"].append(line)

    details["bands"] = list(dict.fromkeys(details["bands"]))
    details["standards"] = [standard.strip() for standard in details["standards"]]
    if any(value for value in details.values()):
        blocks.append(details)

    if interface:
        selected = next(
            (
                block for block in blocks
                if block["interface"]
                and block["interface"].casefold() == interface.casefold()
            ),
            None,
        )
        if selected:
            return selected
        if not blocks:
            raise AdapterCapabilitiesError(
                "Windows did not report adapter driver capabilities."
            )
        if len(blocks) > 1 or blocks[0]["interface"]:
            raise AdapterCapabilitiesError(
                f"Windows did not report driver capabilities for '{interface}'."
            )
    return blocks[0] if blocks else _empty_windows_details()


def _linux_driver(interface):
    if os.path.basename(interface) != interface or interface in {".", ".."}:
        raise AdapterCapabilitiesError("Invalid Linux Wi-Fi interface name.")
    driver_path = f"/sys/class/net/{interface}/device/driver"
    if not os.path.exists(driver_path):
        return None
    return os.path.basename(os.path.realpath(driver_path))


def parse_linux_phy_output(output, interface, driver=None):
    bands = set()
    standards = set()
    interface_modes = set()
    in_modes = False

    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Band "):
            in_modes = False
        if "Supported interface modes:" in stripped:
            in_modes = True
            continue
        if in_modes:
            mode = re.match(r"\*\s+(.+)", stripped)
            if mode:
                interface_modes.add(mode.group(1).strip())
                continue
            if stripped and not stripped.startswith("*"):
                in_modes = False

        if re.match(r"HT Capabilities(?:\s|\()", stripped):
            standards.add("802.11n (HT)")
        if re.match(r"VHT Capabilities(?:\s|\()", stripped):
            standards.add("802.11ac (VHT)")
        if re.match(r"HE Iftypes:", stripped):
            standards.add("802.11ax (HE)")
        if re.match(r"EHT Iftypes:", stripped):
            standards.add("802.11be (EHT)")

        frequency = re.match(r"\*\s+(\d+)\s+MHz\s+\[(\d+)\]", stripped)
        if frequency and "disabled" not in stripped.lower():
            mhz = int(frequency.group(1))
            if 2400 <= mhz < 2500:
                bands.add("2.4 GHz")
            elif 4900 <= mhz < 5925:
                bands.add("5 GHz")
            elif 5925 <= mhz <= 7125:
                bands.add("6 GHz")

    return {
        "interface": interface,
        "driver": driver,
        "vendor": None,
        "provider": None,
        "driver_date": None,
        "driver_version": None,
        "standards": sorted(standards),
        "bands": sorted(bands),
        "security": [],
        "interface_modes": sorted(interface_modes),
    }


def get_adapter_capabilities(interface):
    if not interface:
        raise AdapterCapabilitiesError("Select a Wi-Fi interface first.")

    if IS_WINDOWS:
        output = _run(["netsh", "wlan", "show", "drivers"])
        details = parse_windows_driver_output(output, interface)
        if not details["interface"]:
            details["interface"] = interface
        return details

    if os.path.basename(interface) != interface or interface in {".", ".."}:
        raise AdapterCapabilitiesError("Invalid Linux Wi-Fi interface name.")
    info = _run(["iw", "dev", interface, "info"])
    phy_match = re.search(r"^\s*wiphy\s+(\d+)\s*$", info, re.MULTILINE)
    if not phy_match:
        raise AdapterCapabilitiesError(
            f"Could not identify the wireless PHY for interface '{interface}'."
        )
    phy_output = _run(["iw", "phy", f"phy{phy_match.group(1)}", "info"])
    return parse_linux_phy_output(phy_output, interface, _linux_driver(interface))
