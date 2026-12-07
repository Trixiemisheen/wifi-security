import subprocess

from wifisec.services import updater


def test_manual_update_check_bypasses_elevated_startup_skip(monkeypatch, tmp_path):
    outputs = [
        (0, "true", ""),
        (0, "before", ""),
        (0, "Already up to date.", ""),
        (0, "before", ""),
    ]
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        code, stdout, stderr = outputs.pop(0)
        return subprocess.CompletedProcess(command, code, stdout, stderr)

    monkeypatch.setenv("WIFI_SUITE_SKIP_UPDATE_CHECK", "1")
    monkeypatch.setattr(updater.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(updater.subprocess, "run", fake_run)

    result = updater.check_for_updates(str(tmp_path), force=True)

    assert result == "up-to-date"
    assert len(calls) == 4
    assert calls[2][3:] == ["pull", "--ff-only"]


def test_elevated_startup_check_is_skipped_with_explanation(monkeypatch):
    monkeypatch.setenv("WIFI_SUITE_SKIP_UPDATE_CHECK", "1")
    monkeypatch.setattr(
        updater.shutil,
        "which",
        lambda _name: (_ for _ in ()).throw(AssertionError("Git should not run")),
    )

    assert updater.check_for_updates() == "skipped: disabled for the elevated relaunch"


def test_missing_git_explains_why_update_check_was_skipped(monkeypatch):
    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater.shutil, "which", lambda _name: None)

    assert updater.check_for_updates() == "skipped: Git is not installed or is not on PATH"


def test_failed_git_pull_includes_git_error(monkeypatch, tmp_path):
    outputs = [
        (0, "true", ""),
        (0, "head", ""),
        (1, "", "There is no tracking information for the current branch."),
    ]

    def fake_run(command, **_kwargs):
        code, stdout, stderr = outputs.pop(0)
        return subprocess.CompletedProcess(command, code, stdout, stderr)

    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(updater.subprocess, "run", fake_run)

    assert updater.check_for_updates(str(tmp_path)) == (
        "failed: git pull --ff-only: There is no tracking information for the current branch."
    )
