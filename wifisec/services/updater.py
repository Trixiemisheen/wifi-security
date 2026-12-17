"""Update Git checkouts or safely stage a verified Windows release update."""
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import PurePosixPath

from wifisec.core.config import BASE_DIR, TOOL_VERSION
from wifisec.core.proc import run_hidden

REPOSITORY = "Trixiemisheen/wifi-security"
RELEASES_PAGE = f"https://github.com/{REPOSITORY}/releases/latest"
LATEST_RELEASE_CHECKSUMS = (
    f"https://github.com/{REPOSITORY}/releases/latest/download/SHA256SUMS.txt"
)
MAX_RELEASE_BYTES = 512 * 1024 * 1024
MAX_RELEASE_CONTENT_BYTES = 1024 * 1024 * 1024
_RELEASE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_WINDOWS_ARCHIVE_NAME = re.compile(
    r"^WiFiSecuritySuite-(v\d+\.\d+\.\d+)-windows-x64\.zip$"
)
_CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def _failure_message(result):
    detail = (result.stderr or result.stdout or "").strip()
    if detail:
        return detail.splitlines()[-1]
    return f"git exited with status {result.returncode}"


def _is_frozen_windows():
    return bool(getattr(sys, "frozen", False) and os.name == "nt")


def _read_url(url, limit):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "WiFi-Security-Suite-Updater",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            final_url = urllib.parse.urlparse(response.geturl())
            if final_url.scheme != "https" or final_url.hostname not in {
                "api.github.com",
                "github.com",
                "release-assets.githubusercontent.com",
            }:
                raise ValueError("The update source redirected to an untrusted host.")
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > limit:
                raise ValueError("The update download exceeds the size limit.")
            content = response.read(limit + 1)
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        raise ValueError(f"Could not contact GitHub for updates: {error}") from error
    if len(content) > limit:
        raise ValueError("The update download exceeds the size limit.")
    return content


def _release_metadata():
    try:
        checksum_text = _read_url(
            LATEST_RELEASE_CHECKSUMS, 1024 * 1024
        ).decode("utf-8")
    except UnicodeError as error:
        raise ValueError("GitHub returned an invalid release checksum file.") from error

    packages = []
    for line in checksum_text.splitlines():
        checksum = _CHECKSUM_LINE.fullmatch(line.strip())
        if not checksum:
            continue
        archive_name = checksum.group(2).lstrip("*")
        archive_match = _WINDOWS_ARCHIVE_NAME.fullmatch(archive_name)
        if archive_match and _RELEASE_TAG.fullmatch(archive_match.group(1)):
            packages.append((archive_match.group(1), archive_name))

    if len(packages) != 1:
        raise ValueError(
            "The latest release checksum file must list exactly one supported "
            "Windows package."
        )

    tag, archive_name = packages[0]
    release_url = (
        f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    )
    return {
        "tag_name": tag,
        "assets": [
            {
                "name": archive_name,
                "browser_download_url": f"{release_url}/{archive_name}",
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": f"{release_url}/SHA256SUMS.txt",
            },
        ],
    }


def _release_assets(release):
    if not isinstance(release, dict):
        raise ValueError("GitHub returned an invalid release.")
    tag = release.get("tag_name", "")
    match = _RELEASE_TAG.fullmatch(tag)
    if not match:
        raise ValueError("The latest release has an unsupported version tag.")
    version = tuple(map(int, match.groups()))
    archive_name = f"WiFiSecuritySuite-{tag}-windows-x64.zip"
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise ValueError("The latest release has no Windows package assets.")
    by_name = {
        asset.get("name"): asset
        for asset in assets
        if isinstance(asset, dict) and isinstance(asset.get("name"), str)
    }
    archive = by_name.get(archive_name)
    checksums = by_name.get("SHA256SUMS.txt")
    if archive is None or checksums is None:
        raise ValueError(
            "The latest Windows release does not include a package and SHA-256 "
            "checksum. Download it from the official releases page."
        )
    for asset in (archive, checksums):
        url = urllib.parse.urlparse(str(asset.get("browser_download_url", "")))
        if url.scheme != "https" or url.hostname != "github.com":
            raise ValueError("The release contains an untrusted download URL.")
    return tag, version, archive, checksums


def _parse_sha256(checksum_text, archive_name):
    for line in checksum_text.splitlines():
        match = _CHECKSUM_LINE.fullmatch(line.strip())
        if match and match.group(2).lstrip("*") == archive_name:
            return match.group(1).lower()
    raise ValueError("The release checksum file does not list its Windows package.")


def _verify_and_extract(archive_bytes, expected_digest, destination):
    actual_digest = hashlib.sha256(archive_bytes).hexdigest()
    if actual_digest != expected_digest:
        raise ValueError("The downloaded update failed SHA-256 verification.")

    extracted_total = 0
    seen_paths = set()
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            for entry in archive.infolist():
                filename = entry.filename
                member = PurePosixPath(filename)
                mode = entry.external_attr >> 16
                if (
                    not filename
                    or "\\" in filename
                    or member.is_absolute()
                    or any(part in {"", ".", ".."} for part in member.parts)
                    or any(":" in part for part in member.parts)
                    or mode & 0o170000 == 0o120000
                    or filename in seen_paths
                ):
                    raise ValueError("The release archive contains an unsafe path.")
                seen_paths.add(filename)
                extracted_total += entry.file_size
                if extracted_total > MAX_RELEASE_CONTENT_BYTES:
                    raise ValueError("The release archive exceeds the extraction limit.")
                archive.extract(entry, destination)
    except (zipfile.BadZipFile, OSError, RuntimeError) as error:
        raise ValueError(f"Could not unpack the release archive: {error}") from error


def _locate_package(extraction_dir):
    if os.path.isfile(os.path.join(extraction_dir, "WiFiSecuritySuite.exe")):
        return extraction_dir
    children = os.listdir(extraction_dir)
    if len(children) == 1:
        nested = os.path.join(extraction_dir, children[0])
        if os.path.isdir(nested) and os.path.isfile(
            os.path.join(nested, "WiFiSecuritySuite.exe")
        ):
            return nested
    raise ValueError("The release archive does not contain the expected Windows app.")


def _preserve_user_data(package_dir, install_dir):
    internal_dir = os.path.join(package_dir, "_internal")
    if not os.path.isdir(internal_dir):
        raise ValueError("The release package is missing its _internal directory.")
    data_dirs = ("data", "logs", "reports", "tools", "attack_work")
    for name in data_dirs:
        source = os.path.join(install_dir, name)
        destination = os.path.join(package_dir, name)
        if os.path.isdir(source):
            shutil.copytree(source, destination, dirs_exist_ok=True)
    old_internal = BASE_DIR
    for name in data_dirs:
        source = os.path.join(old_internal, name)
        destination = os.path.join(internal_dir, name)
        if os.path.isdir(source):
            shutil.copytree(source, destination, dirs_exist_ok=True)
    wordlist = os.path.join(old_internal, "wordlist.txt")
    if not os.path.isfile(wordlist):
        wordlist = os.path.join(install_dir, "wordlist.txt")
    if os.path.isfile(wordlist):
        shutil.copy2(wordlist, os.path.join(internal_dir, "wordlist.txt"))


_UPDATER_SCRIPT = r"""
param(
    [Parameter(Mandatory=$true)][string]$InstallDir,
    [Parameter(Mandatory=$true)][string]$StagingDir,
    [Parameter(Mandatory=$true)][string]$StagingParent,
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][int]$OldPid
)
$ErrorActionPreference = 'Stop'
Wait-Process -Id $OldPid -ErrorAction SilentlyContinue
$BackupDir = "$InstallDir.previous-$([guid]::NewGuid().ToString('N'))"
try {
    Move-Item -LiteralPath $InstallDir -Destination $BackupDir
    Move-Item -LiteralPath $StagingDir -Destination $InstallDir
    Start-Process -FilePath (Join-Path $InstallDir $Executable)
} catch {
    $FailureMessage = $_.Exception.Message
    if (Test-Path -LiteralPath $BackupDir) {
        if (Test-Path -LiteralPath $InstallDir) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force
        }
        Move-Item -LiteralPath $BackupDir -Destination $InstallDir
    }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $FailureMessageText = "The WiFi Security Suite update failed; " +
            "the previous application was restored."
        $FailureMessageText += "`n`n$FailureMessage"
        [System.Windows.Forms.MessageBox]::Show($FailureMessageText, "Update failed") | Out-Null
    } catch {}
    throw
}
Remove-Item -LiteralPath $BackupDir -Recurse -Force
if (Test-Path -LiteralPath $StagingParent) {
    Remove-Item -LiteralPath $StagingParent -Recurse -Force
}
"""


def _schedule_package_install(staging_dir, staging_parent, install_dir):
    script_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".ps1",
            prefix="wifisec-update-",
            delete=False,
        ) as script:
            script_path = script.name
            script.write(_UPDATER_SCRIPT)
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script_path,
                "-InstallDir",
                install_dir,
                "-StagingDir",
                staging_dir,
                "-StagingParent",
                staging_parent,
                "-Executable",
                os.path.basename(sys.executable),
                "-OldPid",
                str(os.getpid()),
            ],
            creationflags=creation_flags,
            close_fds=True,
        )
    except OSError as error:
        if script_path and os.path.exists(script_path):
            os.remove(script_path)
        raise ValueError(f"Could not start the Windows update helper: {error}") from error


def _download_and_schedule_update(tag, archive, checksum_asset):
    install_dir = os.path.dirname(os.path.abspath(sys.executable))
    parent_dir = os.path.dirname(install_dir)
    if not os.access(parent_dir, os.W_OK):
        raise ValueError(
            "The application folder is not writable. Extract the suite to a folder "
            "you own, then run the updater again."
        )

    archive_name = archive["name"]
    checksum_content = _read_url(checksum_asset["browser_download_url"], 256 * 1024)
    expected_digest = _parse_sha256(checksum_content.decode("utf-8"), archive_name)
    archive_content = _read_url(archive["browser_download_url"], MAX_RELEASE_BYTES)
    staging_parent = tempfile.mkdtemp(prefix=".wifisec-update-", dir=parent_dir)
    extraction_dir = os.path.join(staging_parent, "unpacked")
    os.makedirs(extraction_dir)
    try:
        _verify_and_extract(archive_content, expected_digest, extraction_dir)
        package_dir = _locate_package(extraction_dir)
        staging_dir = os.path.join(staging_parent, "new-install")
        if package_dir != extraction_dir:
            os.replace(package_dir, staging_dir)
        else:
            os.replace(extraction_dir, staging_dir)
        _preserve_user_data(staging_dir, install_dir)
        _schedule_package_install(staging_dir, staging_parent, install_dir)
    except Exception:
        shutil.rmtree(staging_parent, ignore_errors=True)
        raise
    return f"update-scheduled:{tag}"


def _check_frozen_release_update(force):
    try:
        release = _release_metadata()
        tag, version, archive, checksum_asset = _release_assets(release)
        current_match = _RELEASE_TAG.fullmatch(f"v{TOOL_VERSION}")
        if not current_match:
            raise ValueError("The installed app has an unsupported version string.")
        current_version = tuple(map(int, current_match.groups()))
        if version <= current_version:
            return "up-to-date"
        if not force:
            return f"update-available:{tag}"
        return _download_and_schedule_update(tag, archive, checksum_asset)
    except (ValueError, KeyError, TypeError, OSError) as error:
        return f"failed: {error}"


def check_for_updates(project_dir: str | None = None, force: bool = False) -> str:
    if (
        os.environ.get("WIFI_SUITE_SKIP_UPDATE_CHECK") == "1"
        and not force
    ):
        return "skipped: disabled for the elevated relaunch"

    if _is_frozen_windows() and project_dir is None:
        return _check_frozen_release_update(force)

    project_dir = project_dir or os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    if shutil.which("git") is None:
        return "skipped: Git is not installed or is not on PATH"

    try:
        repo = run_hidden(
            ["git", "-C", project_dir, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=10)
        if repo.returncode != 0 or repo.stdout.strip() != "true":
            return (
                "not-a-repo: this installation is not a Git working tree; "
                f"download updates from {RELEASES_PAGE}"
            )

        before = run_hidden(
            ["git", "-C", project_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        if before.returncode != 0:
            return f"failed: could not read current Git revision: {_failure_message(before)}"

        result = run_hidden(
            ["git", "-C", project_dir, "pull", "--ff-only"],
            capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return f"failed: git pull --ff-only: {_failure_message(result)}"

        after = run_hidden(
            ["git", "-C", project_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        if after.returncode != 0:
            return f"failed: could not verify Git revision: {_failure_message(after)}"

        if before.stdout.strip() != after.stdout.strip():
            return "updated"
        return "up-to-date"
    except (OSError, subprocess.SubprocessError) as error:
        return f"failed: {error}"
