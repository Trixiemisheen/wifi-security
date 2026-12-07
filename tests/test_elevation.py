import ctypes
import sys
from types import SimpleNamespace

import pytest

from wifisec import __main__ as app_entrypoint
from wifisec.services import admin_check, elevation


def test_application_relaunch_skips_second_update_check():
    command = elevation._application_command()

    assert command[1:] == ["-m", "wifisec", "--skip-update-check"]


def test_linux_elevation_uses_pkexec_and_never_prompts_in_app(monkeypatch):
    calls = []
    monkeypatch.setattr(elevation, "IS_WINDOWS", False)
    monkeypatch.setattr(elevation, "IS_LINUX", True)
    monkeypatch.setattr(admin_check, "is_admin", lambda: False)
    monkeypatch.setattr(elevation.shutil, "which", lambda name: "/usr/bin/pkexec")
    monkeypatch.setattr(
        elevation.subprocess,
        "Popen",
        lambda command, **kwargs: calls.append((command, kwargs)),
    )

    assert elevation.launch_elevated() == "requested"
    command, options = calls[0]
    assert command[:2] == ["/usr/bin/pkexec", elevation.sys.executable]
    assert command[-2:] == ["wifisec", "--skip-update-check"]
    assert options["start_new_session"] is True


def test_linux_elevation_reports_missing_pkexec(monkeypatch):
    monkeypatch.setattr(elevation, "IS_WINDOWS", False)
    monkeypatch.setattr(elevation, "IS_LINUX", True)
    monkeypatch.setattr(admin_check, "is_admin", lambda: False)
    monkeypatch.setattr(elevation.shutil, "which", lambda _name: None)

    with pytest.raises(elevation.ElevationError, match="pkexec is not installed"):
        elevation.launch_elevated()


def test_windows_elevation_uses_native_runas_prompt(monkeypatch):
    calls = []

    class FakeShellExecute:
        def __call__(self, *args):
            calls.append(args)
            return 42

    shell_execute = FakeShellExecute()
    shell32 = SimpleNamespace(ShellExecuteW=shell_execute)
    monkeypatch.setattr(
        elevation.ctypes,
        "windll",
        SimpleNamespace(shell32=shell32),
        raising=False,
    )
    monkeypatch.setattr(elevation, "_windows_python", lambda: "C:\\Python\\pythonw.exe")
    monkeypatch.setattr(elevation.os, "getcwd", lambda: "C:\\WiFiSec")

    assert elevation._launch_windows() == "requested"

    assert calls == [(
        None,
        "runas",
        "C:\\Python\\pythonw.exe",
        "-m wifisec --skip-update-check",
        "C:\\WiFiSec",
        1,
    )]
    assert shell_execute.argtypes[0] is ctypes.c_void_p
    assert shell_execute.restype is ctypes.c_void_p


def test_windows_elevation_surfaces_cancelled_or_failed_request(monkeypatch):
    class FakeShellExecute:
        def __call__(self, *_args):
            return 5

    monkeypatch.setattr(
        elevation.ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(ShellExecuteW=FakeShellExecute())),
        raising=False,
    )

    with pytest.raises(elevation.ElevationError, match="did not launch"):
        elevation._launch_windows()


def test_elevation_is_a_noop_when_already_admin(monkeypatch):
    monkeypatch.setattr(admin_check, "is_admin", lambda: True)
    monkeypatch.setattr(elevation, "IS_WINDOWS", True)
    monkeypatch.setattr(
        elevation, "_launch_windows",
        lambda: pytest.fail("Should not launch a second elevated process"),
    )

    assert elevation.launch_elevated() == "already_elevated"


def test_module_entrypoint_skips_update_check(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["wifisec", "--skip-update-check"])
    monkeypatch.delenv("WIFI_SUITE_UPDATE_CHECKED", raising=False)
    monkeypatch.setitem(
        sys.modules,
        "wifisec.ui.main_window",
        SimpleNamespace(run=lambda: 0),
    )

    with pytest.raises(SystemExit, match="0"):
        app_entrypoint.main()

    assert sys.argv == ["wifisec"]
    assert elevation.os.environ["WIFI_SUITE_SKIP_UPDATE_CHECK"] == "1"
