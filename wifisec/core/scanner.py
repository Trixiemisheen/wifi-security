"""WiFi scanning and analysis logic (refactored from wifisec.py). No GUI, no input()."""
import csv
import json
import os
import re
import subprocess
from datetime import datetime

from wifisec.core.config import DATA_DIR, REPORTS_DIR, SCAN_TIMEOUT, TOOL_NAME
from wifisec.core.logging_utils import log_event
from wifisec.core.proc import run_hidden

IS_WINDOWS = (os.name == "nt")


class Color:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    END = "\033[0m"


def c(text, *styles):
    return f"{''.join(styles)}{text}{Color.END}"


def _run_text_command(command, timeout=None):
    encoding = "mbcs" if IS_WINDOWS else "utf-8"
    return run_hidden(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=True,
        encoding=encoding,
        errors="replace",
    )


# --------- interface detection ---------
def get_wifi_interfaces():
    if IS_WINDOWS:
        return _get_wifi_interfaces_windows()
    return _get_wifi_interfaces_linux()


def _get_wifi_interfaces_windows():
    interfaces = []
    try:
        output = _run_text_command(
            ["netsh", "wlan", "show", "interfaces"],
            timeout=10,
        ).stdout
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
    ) as error:
        log_event(f"Failed to list Wi-Fi interfaces: {type(error).__name__}")
        return []
    for line in output.splitlines():
        m = re.match(r"(?:Name|Nom)\s*:\s*(.+)", line.strip(), re.IGNORECASE)
        if m:
            interfaces.append(m.group(1).strip())
    return interfaces


def _get_wifi_interfaces_linux():
    interfaces = []
    if not os.path.isdir("/sys/class/net"):
        return interfaces
    for iface in os.listdir("/sys/class/net"):
        if iface == "lo":
            continue
        try:
            out = _run_text_command(["iwconfig", iface], timeout=5).stdout
            if "no wireless extensions" not in out.lower():
                interfaces.append(iface)
        except (
            subprocess.CalledProcessError,
            FileNotFoundError,
            subprocess.TimeoutExpired,
        ):
            continue
    return interfaces


# --------- WPS state ---------
# net["WPS"] is True (confirmed on), False (confirmed off / not advertised
# where the scan lists the full IE set), or None (the OS scan did not expose
# it -- e.g. netsh and nmcli list output). Unknown is never guessed.
_WPS_ON = {"true", "on", "enabled", "enable", "yes", "1"}
_WPS_OFF = {"false", "off", "disabled", "disable", "no", "0"}


def wps_state(network):
    """Normalise a network's WPS value to True / False / None."""
    value = (network or {}).get("WPS")
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().casefold()
    if text in _WPS_ON:
        return True
    if text in _WPS_OFF:
        return False
    return None


def wps_label(network):
    state = wps_state(network)
    return "On" if state is True else "Off" if state is False else "Unknown"


def _parse_wps_value(text):
    value = str(text or "").strip().casefold()
    if value in _WPS_ON:
        return True
    if value in _WPS_OFF:
        return False
    return None


# --------- scanning ---------
def scan_wifi(interface=None, timeout=SCAN_TIMEOUT):
    log_event(f"Scan started on interface: {interface}")
    if IS_WINDOWS:
        networks = _scan_windows(timeout)
    else:
        if not interface:
            networks = []
        else:
            networks = _scan_linux(interface, timeout)
    log_event(f"Scan finished: {len(networks)} AP(s) found")
    return networks


def _scan_windows(timeout):
    try:
        output = _run_text_command(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            timeout=timeout + 5,
        ).stdout
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
    ) as error:
        log_event(f"Windows Wi-Fi scan failed: {type(error).__name__}")
        return []
    networks = _parse_netsh_output(output)
    for net in networks:
        raw = str(net.get("Signal", "0")).strip()
        try:
            val = int(raw.rstrip("%"))
        except (ValueError, TypeError):
            val = 0
        net["Quality(%)"] = max(0, min(100, val))
        net["Signal"] = f"{val}%"
    return networks


def _parse_netsh_output(output):
    networks = []
    ssid = auth = enc = None
    ssid_wps = None
    for raw in output.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID \d+\s*:\s*(.*)$", line)
        if m:
            ssid = m.group(1).strip() or "<HIDDEN>"
            auth = enc = None
            ssid_wps = None
            continue
        m = re.match(r"WPS\s*:\s*(.*)$", line, re.IGNORECASE)
        if m:
            # netsh does not normally expose WPS; honour it where a
            # Windows build/driver does report it, per-BSSID if we are
            # already inside a BSSID block, else for the whole SSID.
            if networks and networks[-1]["ESSID"] == (ssid or "<UNKNOWN>"):
                networks[-1]["WPS"] = _parse_wps_value(m.group(1))
            else:
                ssid_wps = _parse_wps_value(m.group(1))
            continue
        m = re.match(r"(?:Authentication|Authentification)\s*:\s*(.*)$", line)
        if m:
            auth = m.group(1).strip()
            continue
        m = re.match(r"(?:Encryption|Chiffrement)\s*:\s*(.*)$", line)
        if m:
            enc = m.group(1).strip()
            continue
        m = re.match(r"BSSID \d+\s*:\s*([0-9A-Fa-f:]{17})", line)
        if m:
            networks.append({
                "ESSID": ssid or "<UNKNOWN>",
                "BSSID": m.group(1),
                "Channel": "N/A",
                "Authentication": auth or "Open",
                "Encryption": _detect_encryption(f"{auth or ''} {enc or ''}"),
                "Signal": "0",
                "Quality(%)": 0,
                "WPS": ssid_wps,
            })
            continue
        m = re.match(r"Signal\s*:\s*(\d+)%", line)
        if m and networks:
            networks[-1]["Signal"] = f"{m.group(1)}%"
            networks[-1]["Quality(%)"] = int(m.group(1))
            continue
        m = re.match(r"(?:Channel|Canal)\s*:\s*(\d+)", line)
        if m and networks:
            networks[-1]["Channel"] = m.group(1)
    return networks


def _scan_linux(interface, timeout):
    try:
        output = _run_text_command(
            ["iwlist", interface, "scan"],
            timeout=timeout + 10,
        ).stdout
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
    ) as error:
        log_event(f"Linux Wi-Fi scan failed: {type(error).__name__}")
        return _scan_linux_nmcli(timeout)
    networks = []
    for cell in output.split("Cell "):
        if "ESSID:" in cell:
            net = _parse_iwlist_cell(cell)
            if net:
                networks.append(net)
    return networks


def _scan_linux_nmcli(timeout):
    """Fallback when iwlist is unavailable. nmcli list output does not
    expose WPS, so those networks honestly report WPS as unknown."""
    try:
        output = _run_text_command(
            ["nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL,SECURITY",
             "device", "wifi", "list", "--rescan", "no"],
            timeout=timeout + 5,
        ).stdout
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
    ) as error:
        log_event(f"Linux nmcli scan failed: {type(error).__name__}")
        return []
    return _parse_nmcli_output(output)


def _parse_nmcli_output(output):
    networks = []
    for line in (output or "").splitlines():
        if not line.strip():
            continue
        # nmcli terse mode escapes ':' inside fields as '\:'.
        fields = re.split(r"(?<!\\):", line)
        if len(fields) < 5:
            continue
        bssid, essid, channel, signal, security = (
            field.replace("\\:", ":").strip() for field in fields[:5]
        )
        try:
            quality = max(0, min(100, int(signal)))
        except ValueError:
            quality = 0
        networks.append({
            "ESSID": essid or "<HIDDEN>",
            "BSSID": bssid,
            "Channel": channel or "N/A",
            "Encryption": (
                "OPEN" if security in ("", "--")
                else _detect_encryption(security)
            ),
            "Signal": f"{quality}%",
            "Quality(%)": quality,
            "WPS": None,
        })
    return networks


def _parse_iwlist_cell(cell):
    net = {}
    m = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", cell)
    net["BSSID"] = m.group(1) if m else ""
    m = re.search(r'ESSID:"(.*)"', cell)
    net["ESSID"] = m.group(1) if m else "<HIDDEN>"
    m = re.search(r"Channel:(\d+)", cell)
    net["Channel"] = m.group(1) if m else "N/A"
    m = re.search(r"Frequency:([\d.]+)\s*GHz", cell)
    net["Frequency"] = m.group(1) if m else ""
    m_q = re.search(r"Quality=(\d+)/(\d+)", cell)
    if m_q:
        try:
            q, max_q = int(m_q.group(1)), int(m_q.group(2))
            pct = int((q / max_q) * 100) if max_q else 0
        except (ValueError, ZeroDivisionError):
            pct = 0
    else:
        pct = 0
    net["Quality(%)"] = max(0, min(100, pct))
    net["Signal"] = f"{pct}%"
    net["Encryption"] = _detect_encryption(cell)
    # WPS is advertised as a vendor IE (OUI 00:50:F2, type 04); iwlist
    # renders it as "IE: Unknown: 0050F204..." or, on some builds, "WPS".
    compact = re.sub(r"[^0-9A-Fa-f]", "", cell).upper()
    if "0050F204" in compact or re.search(r"\bWPS\b", cell):
        net["WPS"] = True
    elif "IE:" in cell:
        # iwlist listed the advertised IEs and WPS was not among them.
        net["WPS"] = False
    else:
        net["WPS"] = None
    return net


def _detect_encryption(text):
    t = (text or "").upper()
    if "WPA2" in t and "WPA3" in t:
        return "WPA2/WPA3 Transition"
    if "WPA3" in t:
        return "WPA3"
    if "WPA2" in t:
        return "WPA2"
    if "WPA" in t:
        return "WPA"
    if "WEP" in t or "PRIVACY" in t:
        return "WEP"
    if "ENCRYPTION KEY:ON" in t:
        return "WEP"
    return "OPEN"


# --------- analysis ---------
def analyze_signal(networks):
    for net in networks:
        raw = str(net.get("Signal", "")).strip()
        try:
            if raw.lower().endswith("dbm"):
                dbm = int(re.sub(r"[^\-\d]", "", raw))
                quality = (dbm + 100) * 2
            elif raw.endswith("%"):
                quality = int(raw.rstrip("%"))
            else:
                quality = int(raw) if raw else 0
        except (ValueError, TypeError):
            quality = 0
        net["Quality(%)"] = max(0, min(100, quality))
        net["Signal"] = raw
    return networks


def analyze_channels(networks):
    cnt = {}
    for net in networks:
        ch = net.get("Channel", "N/A")
        cnt[ch] = cnt.get(ch, 0) + 1
    return cnt


def filter_networks(networks, security=None, ssid=None, min_quality=0):
    filtered = []
    for net in networks:
        if security and net.get("Encryption", "") != security:
            continue
        if ssid and ssid.lower() not in net.get("ESSID", "").lower():
            continue
        try:
            q = int(net.get("Quality(%)", 0) or 0)
        except (ValueError, TypeError):
            q = 0
        if q < min_quality:
            continue
        filtered.append(net)
    return filtered


# --------- security assessment ---------
def _assess_security(net):
    enc = str(net.get("Encryption", "")).upper()
    if "WPA2" in enc and "WPA3" in enc:
        return "COMPATIBILITY MODE (WPA2/WPA3 TRANSITION)"
    if "WPA3" in enc:
        return "SECURE (WPA3)"
    if "WPA2" in enc:
        return "MODERATE (WPA2)"
    if "WPA" in enc:
        return "WEAK (WPA)"
    if "WEP" in enc:
        return "WEAK (WEP)"
    if enc in ("", "OPEN", "NONE"):
        return "UNSECURED (OPEN)"
    return "UNKNOWN"


def security_assessment(networks):
    for net in networks:
        net["Security Level"] = _assess_security(net)
    return networks


def generate_report(networks, anonymize=False):
    report = []
    for i, net in enumerate(networks, 1):
        report.append([
            i,
            f"Network {i}" if anonymize else net.get("ESSID", ""),
            "Redacted" if anonymize else net.get("BSSID", ""),
            net.get("Channel", ""),
            net.get("Quality(%)", ""),
            net.get("Encryption", ""),
            _assess_security(net),
            wps_label(net),
        ])
    return report


def _report_summary(report):
    counts = {
        "WPA3 (secure)": 0,
        "WPA3 transition (compatibility)": 0,
        "WPA2 (moderate)": 0,
        "Legacy WPA/WEP (weak)": 0,
        "Open (unsecured)": 0,
        "Unknown": 0,
        "WPS on": 0,
    }
    for row in report:
        level = str(row[6]).upper() if len(row) > 6 else ""
        if "WPA2" in level and "WPA3" in level:
            counts["WPA3 transition (compatibility)"] += 1
        elif "WPA3" in level:
            counts["WPA3 (secure)"] += 1
        elif "WPA2" in level:
            counts["WPA2 (moderate)"] += 1
        elif "WEP" in level or "(WPA)" in level:
            counts["Legacy WPA/WEP (weak)"] += 1
        elif "OPEN" in level:
            counts["Open (unsecured)"] += 1
        else:
            counts["Unknown"] += 1
        if len(row) > 7 and str(row[7]).strip().casefold() == "on":
            counts["WPS on"] += 1
    return counts


def _report_recommendations(counts):
    recommendations = []
    if counts["WPA3 transition (compatibility)"]:
        recommendations.append(
            "WPA2/WPA3 transition mode preserves WPA2 compatibility. If all devices "
            "support WPA3, consider WPA3-only; a passive scan cannot tell which "
            "protocol connected clients negotiate.")
    if counts["Open (unsecured)"]:
        recommendations.append(
            "Open networks provide no Wi-Fi encryption. Avoid sending sensitive "
            "information over them; if you manage one, enable WPA2-AES or WPA3.")
    if counts["Legacy WPA/WEP (weak)"]:
        recommendations.append(
            "Replace legacy WPA or WEP with WPA2-AES at minimum, or WPA3 where "
            "supported. Check router firmware for updates.")
    if counts["WPA2 (moderate)"]:
        recommendations.append(
            "WPA2 is widely supported. Consider WPA3 when compatible, and use a "
            "unique, long Wi-Fi passphrase.")
    if counts["WPA3 (secure)"]:
        recommendations.append(
            "Keep WPA3 router firmware current and use a unique, long passphrase.")
    if counts.get("WPS on"):
        recommendations.append(
            "WPS is on for at least one observed network. WPS PIN mode is a "
            "known weak door into many routers; if you administer one, disable "
            "WPS (PIN and push-button) in the router admin page.")
    if counts["Unknown"]:
        recommendations.append(
            "Verify the security mode of networks reported as unknown in the "
            "router or access-point settings.")
    if not recommendations:
        recommendations.append(
            "No networks were listed. Run a scan in range of the access points "
            "you want to assess.")
    return recommendations


# --------- export ---------
def save_results_csv(networks, filename="wifi_results.csv"):
    if not networks:
        return None
    path = os.path.join(DATA_DIR, filename)
    fields = ["ESSID", "BSSID", "Channel", "Encryption",
              "Signal", "Quality(%)", "Security Level", "WPS"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows({**net, "WPS": wps_label(net)} for net in networks)
    return path


def save_results_json(networks, filename="wifi_results.json"):
    if not networks:
        return None
    path = os.path.join(DATA_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(networks, f, indent=4)
    return path


def save_report_csv(report, filename="wifi_report.csv"):
    path = os.path.join(REPORTS_DIR, filename)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["#", "ESSID", "BSSID", "Channel", "Quality(%)",
                    "Encryption", "Security Level", "WPS"])
        w.writerows(report)
    return path


def export_report_txt(report, filename=None):
    if not filename:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"wifi_report_{ts}.txt"
    path = os.path.join(REPORTS_DIR, filename)
    try:
        from tabulate import tabulate
    except ImportError:
        return None
    headers = ["#", "ESSID", "BSSID", "Ch", "Q(%)", "Encryption", "Security Level", "WPS"]
    body = tabulate(report, headers=headers, tablefmt="grid")
    counts = _report_summary(report)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"{TOOL_NAME} - Security Report\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write(f"Total networks: {len(report)}\n\n")
        f.write("Security summary:\n")
        for label, count in counts.items():
            f.write(f"  {label}: {count}\n")
        f.write("\nRecommended actions:\n")
        for recommendation in _report_recommendations(counts):
            f.write(f"  - {recommendation}\n")
        f.write("\nNetworks:\n")
        f.write(body)
        f.write("\n\n--- End of Report ---\n")
    return path