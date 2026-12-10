"""Export minimal system details and allow-listed, sanitized app log events."""
import json
import os
import platform
import re
import tempfile
from datetime import datetime

from wifisec.core.config import LOG_FILE, TOOL_NAME, TOOL_VERSION
from wifisec.core.scanner import IS_WINDOWS
from wifisec.core.toolchain import LINUX_TOOLS, WINDOWS_TOOLS, tool_report

MAX_LOG_BYTES = 256 * 1024
MAX_LOG_EVENTS = 50
_LOG_PREFIX = re.compile(r"^\[(?P<timestamp>[^\]]+)\] INFO (?P<message>.*)$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}$")
_FAILURE_MESSAGE = re.compile(
    r"^(?P<event>Failed to list Wi-Fi interfaces|"
    r"Windows Wi-Fi scan failed|Linux Wi-Fi scan failed): "
    r"(?P<error>[A-Za-z][A-Za-z0-9_]*)$"
)


class SupportBundleError(Exception):
    """Raised when a support bundle cannot be created or saved."""


def _recent_sanitized_log_events():
    events = []
    try:
        with open(LOG_FILE, "rb") as log_file:
            log_file.seek(0, os.SEEK_END)
            size = log_file.tell()
            log_file.seek(max(0, size - MAX_LOG_BYTES))
            lines = log_file.read().decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return events
    except OSError as error:
        raise SupportBundleError(f"Could not read the app log: {error}") from error

    for line in lines:
        prefix = _LOG_PREFIX.match(line)
        if not prefix or not _TIMESTAMP.fullmatch(prefix.group("timestamp")):
            continue
        failure = _FAILURE_MESSAGE.fullmatch(prefix.group("message"))
        if failure:
            events.append({
                "timestamp": prefix.group("timestamp"),
                "event": failure.group("event"),
                "error_type": failure.group("error"),
            })
    return events[-MAX_LOG_EVENTS:]


def build_support_bundle():
    """Return a shareable dict without raw log lines, identifiers, or tool paths."""
    tools = tool_report(WINDOWS_TOOLS if IS_WINDOWS else LINUX_TOOLS)
    return {
        "format": "wifisec-support-bundle",
        "format_version": 1,
        "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "application": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "system": {
            "platform": platform.system(),
            "platform_release": platform.release(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
        },
        "optional_tools_available": {
            name: bool(path) for name, path in tools.items()
        },
        "sanitized_scanner_failures": _recent_sanitized_log_events(),
        "privacy": (
            "Raw logs, network names, BSSIDs, IP addresses, saved profiles, "
            "credentials, and full tool paths are not included."
        ),
    }


def save_support_bundle(path):
    """Write a support bundle atomically to the user-selected path."""
    bundle = build_support_bundle()
    directory = os.path.dirname(os.path.abspath(path))
    temporary_path = None
    try:
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix=".wifisec_support_",
            suffix=".tmp",
            delete=False,
        ) as bundle_file:
            temporary_path = bundle_file.name
            json.dump(bundle, bundle_file, indent=2)
            bundle_file.write("\n")
        os.replace(temporary_path, path)
    except OSError as error:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise SupportBundleError(f"Could not save support bundle: {error}") from error
    return path
