"""Start a fresh application process after an update has been applied."""
import os
import subprocess
import sys

IS_WINDOWS = os.name == "nt"


class AppRestartError(Exception):
    """Raised when the replacement application process cannot be started."""


def _restart_command():
    executable = sys.executable
    if IS_WINDOWS and os.path.basename(executable).casefold() in {
        "python.exe",
        "python3.exe",
    }:
        gui_executable = os.path.join(os.path.dirname(executable), "pythonw.exe")
        if os.path.isfile(gui_executable):
            executable = gui_executable
    return [executable, "-m", "wifisec", "--skip-update-check"]


def start_replacement_process():
    command = _restart_command()
    try:
        return subprocess.Popen(command, cwd=os.getcwd())
    except OSError as error:
        raise AppRestartError(f"Could not restart WiFi Security Suite: {error}") from error
