"""Launch a separate elevated application instance using OS authorization."""
import ctypes
import os
import shutil
import subprocess
import sys

IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")


class ElevationError(Exception):
    """Raised when an elevated instance cannot be launched."""


def _application_command():
    return [sys.executable, "-m", "wifisec", "--skip-update-check"]


def _windows_python():
    executable = sys.executable
    if os.path.basename(executable).casefold() in {"python.exe", "python3.exe"}:
        gui_executable = os.path.join(os.path.dirname(executable), "pythonw.exe")
        if os.path.isfile(gui_executable):
            return gui_executable
    return executable


def _launch_windows():
    parameters = subprocess.list2cmdline(
        ["-m", "wifisec", "--skip-update-check"])
    try:
        shell_execute = ctypes.windll.shell32.ShellExecuteW
        shell_execute.argtypes = (
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_int,
        )
        shell_execute.restype = ctypes.c_void_p
        result = shell_execute(
            None,
            "runas",
            _windows_python(),
            parameters,
            os.getcwd(),
            1,
        )
    except (AttributeError, OSError) as error:
        raise ElevationError(f"Could not request Windows elevation: {error}") from error
    if not result or result <= 32:
        raise ElevationError(
            f"Windows did not launch the elevated app (ShellExecute code {result}).")
    return "requested"


def _launch_linux():
    pkexec = shutil.which("pkexec")
    if not pkexec:
        raise ElevationError(
            "pkexec is not installed. Install pkexec and ensure a desktop "
            "PolicyKit authentication agent is running.")
    try:
        subprocess.Popen(
            [pkexec, *_application_command()],
            cwd=os.getcwd(),
            start_new_session=True,
        )
    except OSError as error:
        raise ElevationError(f"Could not start pkexec: {error}") from error
    return "requested"


def elevation_supported():
    return IS_WINDOWS or IS_LINUX


def launch_elevated():
    """Request OS authorization; this application never handles credentials."""
    from wifisec.services.admin_check import is_admin

    if is_admin():
        return "already_elevated"
    if IS_WINDOWS:
        return _launch_windows()
    if IS_LINUX:
        return _launch_linux()
    raise ElevationError("Elevated relaunch is supported only on Windows and Linux.")
