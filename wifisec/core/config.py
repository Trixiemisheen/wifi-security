"""Central configuration for WiFi Security Suite."""
import os
import posixpath
import sys


def _get_base_dir(module_file):
    module_dir = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(module_file)
    )))
    if not getattr(sys, "frozen", False):
        return module_dir

    if sys.platform.startswith("linux") and os.environ.get("APPIMAGE"):
        data_home = os.environ.get("XDG_DATA_HOME", "")
        if not posixpath.isabs(data_home):
            data_home = posixpath.join(posixpath.expanduser("~"), ".local", "share")
        return posixpath.join(data_home, "wifisec-suite")

    executable_dir = os.path.dirname(os.path.abspath(sys.executable))
    extraction_dir = getattr(sys, "_MEIPASS", "")
    if extraction_dir:
        try:
            if os.path.normcase(os.path.commonpath((
                os.path.abspath(extraction_dir),
                executable_dir,
            ))) == os.path.normcase(executable_dir):
                return module_dir
        except ValueError:
            pass
    return executable_dir


BASE_DIR = _get_base_dir(__file__)
DATA_DIR = os.path.join(BASE_DIR, "data")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
WORK_DIR = os.path.join(BASE_DIR, "attack_work")


def resource_path(*path_parts):
    """Resolve a read-only asset from source or the PyInstaller bundle."""
    bundle_dir = getattr(sys, "_MEIPASS", BASE_DIR)
    if not getattr(sys, "frozen", False):
        bundle_dir = BASE_DIR
    return os.path.join(bundle_dir, *path_parts)


for _d in (DATA_DIR, LOGS_DIR, REPORTS_DIR, WORK_DIR):
    os.makedirs(_d, exist_ok=True)

LOG_FILE = os.path.join(LOGS_DIR, "wifi_security_tool.log")
RESULTS_FILE = os.path.join(DATA_DIR, "network.csv")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

TOOL_NAME = "WiFi Security Suite"
TOOL_VERSION = "4.3.0"
AUTHOR = "Trixie Misheen"
BANNER_CREDIT = f"{TOOL_NAME} v{TOOL_VERSION} | Created by {AUTHOR}"

IS_WINDOWS = (os.name == "nt")

SCAN_TIMEOUT = 10

# Pentest defaults
PENTEST_CONFIG = {
    "wordlist": os.path.join(BASE_DIR, "wordlist.txt"),
    "work_dir": WORK_DIR,
    "scan_timeout": 10,
    "deauth_count": 5,
    "handshake_wait": 45,
    "crack_timeout": 300,
    "connect_wait": 25,
    "min_quality": 30,
    "max_targets": 3,
    "pmkid_wait": 20,
    "client_scan": 15,
}