import hashlib
import io
import subprocess
import zipfile

import pytest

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


def _release(tag="v4.2.2"):
    archive_name = f"WiFiSecuritySuite-{tag}-windows-x64.zip"
    return {
        "tag_name": tag,
        "assets": [
            {
                "name": archive_name,
                "browser_download_url": (
                    f"https://github.com/Trixiemisheen/wifi-security/releases/"
                    f"download/{tag}/{archive_name}"
                ),
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": (
                    f"https://github.com/Trixiemisheen/wifi-security/releases/"
                    f"download/{tag}/SHA256SUMS.txt"
                ),
            },
        ],
    }


def test_release_metadata_reads_latest_windows_package_from_checksum_manifest(
    monkeypatch,
):
    manifest = "\n".join((
        "1" * 64 + "  WiFiSecuritySuite-v4.2.2-portable.exe",
        "2" * 64 + "  WiFiSecuritySuite-v4.2.2-Setup.exe",
        "3" * 64 + "  WiFiSecuritySuite-v4.2.2-windows-x64.zip",
    ))
    requests = []

    def read_url(url, limit):
        requests.append((url, limit))
        return manifest.encode("utf-8")

    monkeypatch.setattr(updater, "_read_url", read_url)

    release = updater._release_metadata()
    tag, version, archive, checksums = updater._release_assets(release)

    assert requests == [(updater.LATEST_RELEASE_CHECKSUMS, 1024 * 1024)]
    assert tag == "v4.2.2"
    assert version == (4, 2, 2)
    assert archive["name"] == "WiFiSecuritySuite-v4.2.2-windows-x64.zip"
    assert checksums["name"] == "SHA256SUMS.txt"


def test_frozen_windows_install_reports_release_update_available(monkeypatch):
    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater, "TOOL_VERSION", "4.1.7")
    monkeypatch.setattr(updater, "_is_frozen_windows", lambda: True)
    monkeypatch.setattr(updater, "TOOL_VERSION", "4.2.1")
    monkeypatch.setattr(updater, "_release_metadata", _release)

    assert updater.check_for_updates() == "update-available:v4.2.2"


def test_forced_frozen_windows_update_downloads_only_verified_release(monkeypatch):
    release = _release()
    calls = []

    def stage(tag, archive, checksums):
        calls.append((tag, archive["name"], checksums["name"]))
        return "update-scheduled:v4.2.2"

    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater, "TOOL_VERSION", "4.1.7")
    monkeypatch.setattr(updater, "_is_frozen_windows", lambda: True)
    monkeypatch.setattr(updater, "TOOL_VERSION", "4.2.1")
    monkeypatch.setattr(updater, "_release_metadata", lambda: release)
    monkeypatch.setattr(updater, "_download_and_schedule_update", stage)

    assert updater.check_for_updates(force=True) == "update-scheduled:v4.2.2"
    assert calls == [(
        "v4.2.2",
        "WiFiSecuritySuite-v4.2.2-windows-x64.zip",
        "SHA256SUMS.txt",
    )]


def test_frozen_windows_install_is_up_to_date(monkeypatch):
    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater, "TOOL_VERSION", "4.1.7")
    monkeypatch.setattr(updater, "_is_frozen_windows", lambda: True)
    monkeypatch.setattr(updater, "_release_metadata", lambda: _release("v4.2.2"))

    assert updater.check_for_updates() == "up-to-date"


def test_release_assets_require_https_and_checksum_file():
    release = _release()
    release["assets"][0]["browser_download_url"] = "http://example.com/update.zip"

    try:
        updater._release_assets(release)
    except ValueError as error:
        assert "untrusted download URL" in str(error)
    else:
        raise AssertionError("Untrusted release URL should not be accepted")


def test_release_archive_verification_rejects_bad_hash_and_traversal(tmp_path):
    valid_archive = io.BytesIO()
    with zipfile.ZipFile(valid_archive, "w") as archive:
        archive.writestr("WiFiSecuritySuite.exe", b"exe")
        archive.writestr("_internal/app.pyc", b"module")
    archive_bytes = valid_archive.getvalue()

    with pytest.raises(ValueError, match="SHA-256"):
        updater._verify_and_extract(archive_bytes, "0" * 64, str(tmp_path))

    extracted = tmp_path / "valid"
    extracted.mkdir()
    updater._verify_and_extract(
        archive_bytes,
        hashlib.sha256(archive_bytes).hexdigest(),
        str(extracted),
    )
    assert updater._locate_package(str(extracted)) == str(extracted)

    traversal_archive = io.BytesIO()
    with zipfile.ZipFile(traversal_archive, "w") as archive:
        archive.writestr("../outside.txt", b"unsafe")
    traversal_bytes = traversal_archive.getvalue()

    with pytest.raises(ValueError, match="unsafe path"):
        updater._verify_and_extract(
            traversal_bytes,
            hashlib.sha256(traversal_bytes).hexdigest(),
            str(tmp_path),
        )


def test_release_staging_preserves_user_data_in_both_existing_locations(
    tmp_path, monkeypatch
):
    old_internal = tmp_path / "old" / "_internal"
    install_dir = tmp_path / "old"
    package_dir = tmp_path / "stage"
    (old_internal / "data").mkdir(parents=True)
    (old_internal / "data" / "settings.json").write_text("settings", encoding="utf-8")
    (old_internal / "wordlist.txt").write_text("internal words", encoding="utf-8")
    (install_dir / "tools").mkdir()
    (install_dir / "tools" / "hashcat.exe").write_text("tool", encoding="utf-8")
    (package_dir / "_internal").mkdir(parents=True)
    (package_dir / "_internal" / "data").mkdir()
    monkeypatch.setattr(updater, "BASE_DIR", str(old_internal))

    updater._preserve_user_data(str(package_dir), str(install_dir))

    assert (
        package_dir / "_internal" / "data" / "settings.json"
    ).read_text(encoding="utf-8") == "settings"
    assert (
        package_dir / "tools" / "hashcat.exe"
    ).read_text(encoding="utf-8") == "tool"
    assert (
        package_dir / "_internal" / "wordlist.txt"
    ).read_text(encoding="utf-8") == "internal words"


def test_non_repo_status_points_to_releases_page(monkeypatch, tmp_path):
    monkeypatch.delenv("WIFI_SUITE_SKIP_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updater, "_is_frozen_windows", lambda: False)
    monkeypatch.setattr(updater.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(
        updater.subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 128, "", "no repo"),
    )

    result = updater.check_for_updates(str(tmp_path))

    assert result.startswith("not-a-repo:")
    assert updater.RELEASES_PAGE in result
