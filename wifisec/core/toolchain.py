"""Resolve external binaries from PATH or the bundled tools/ folder."""
import os
import shutil

from wifisec.core.config import BASE_DIR

TOOLS_DIR = os.path.join(BASE_DIR, "tools")

# Advertised/checked tools. On Windows, hcxdumptool cannot capture and
# hcxpcapngtool only converts captures, so the checked set favours tools
# that actually run there: tshark (inspect captures) and nmap (see what
# your own devices expose). hcxpcapngtool is still used opportunistically
# by the cracker when present; it is just no longer advertised/required.
WINDOWS_TOOLS = ["hashcat", "etl2pcapng", "tshark", "nmap"]
LINUX_TOOLS = ["airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng",
               "hcxdumptool", "hcxpcapngtool", "hashcat", "tshark", "nmap"]

INSTALL_HINTS = {
    "hashcat": (
        "Download the Windows release (hashcat-X.Y.Z.7z) from "
        "github.com/hashcat/hashcat/releases"
    ),
    "hcxpcapngtool": (
        "Optional capture converter: hcxtools from "
        "github.com/ZerBea/hcxtools/releases"
    ),
    "hcxdumptool": "Linux capture tool: apt install hcxdumptool",
    "etl2pcapng": "Download from github.com/microsoft/etl2pcapng/releases",
    "tshark": "Install Wireshark (tshark is included) from wireshark.org",
    "nmap": "Install Nmap from nmap.org",
    "airmon-ng": "apt install aircrack-ng",
    "airodump-ng": "apt install aircrack-ng",
    "aireplay-ng": "apt install aircrack-ng",
    "aircrack-ng": "apt install aircrack-ng",
}

_WINDOWS_INSTALL_DIRS = {
    "tshark": ("Wireshark",),
    "nmap": ("Nmap",),
}


def _names(name):
    return [name + ".exe", name] if os.name == "nt" else [name]


def find_tool(name):
    """Find a binary: PATH, tools/, known install dirs, tools/<subdir>/."""
    for cand in _names(name):
        path = shutil.which(cand)
        if path:
            return path
    for cand in _names(name):
        path = os.path.join(TOOLS_DIR, cand)
        if os.path.isfile(path):
            return path
    if os.name == "nt":
        roots = (
            os.environ.get("ProgramFiles", "C:\\Program Files"),
            os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"),
        )
        for root in roots:
            for folder in _WINDOWS_INSTALL_DIRS.get(name, ()):
                for cand in _names(name):
                    path = os.path.join(root, folder, cand)
                    if os.path.isfile(path):
                        return path
    if os.path.isdir(TOOLS_DIR):
        for entry in sorted(os.listdir(TOOLS_DIR)):
            sub = os.path.join(TOOLS_DIR, entry)
            if not os.path.isdir(sub):
                continue
            for cand in _names(name):
                path = os.path.join(sub, cand)
                if os.path.isfile(path):
                    return path
    return None


def tool_report(names=None):
    names = names or (WINDOWS_TOOLS if os.name == "nt" else LINUX_TOOLS)
    return {name: find_tool(name) for name in names}


def ensure_tools_dir():
    os.makedirs(TOOLS_DIR, exist_ok=True)
    return TOOLS_DIR
