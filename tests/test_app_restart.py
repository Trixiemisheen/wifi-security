import pytest

from wifisec.services import app_restart


def test_restart_starts_module_entrypoint_and_skips_duplicate_update_check(
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(app_restart, "IS_WINDOWS", False)
    monkeypatch.setattr(app_restart.sys, "executable", "/usr/bin/python3")
    monkeypatch.setattr(app_restart.os, "getcwd", lambda: "/home/user/wifi-security")
    monkeypatch.setattr(
        app_restart.subprocess,
        "Popen",
        lambda command, **kwargs: calls.append((command, kwargs)),
    )

    app_restart.start_replacement_process()

    assert calls == [(
        ["/usr/bin/python3", "-m", "wifisec", "--skip-update-check"],
        {"cwd": "/home/user/wifi-security"},
    )]


def test_restart_reports_failure_to_start_replacement(monkeypatch):
    monkeypatch.setattr(
        app_restart.subprocess,
        "Popen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("launch failed")),
    )

    with pytest.raises(app_restart.AppRestartError, match="launch failed"):
        app_restart.start_replacement_process()
