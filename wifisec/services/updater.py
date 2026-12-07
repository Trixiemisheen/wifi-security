"""Git-based updater (refactored from suite_updater.py). Returns a status string."""
import os
import shutil
import subprocess


def _failure_message(result):
    detail = (result.stderr or result.stdout or "").strip()
    if detail:
        return detail.splitlines()[-1]
    return f"git exited with status {result.returncode}"


def check_for_updates(project_dir: str | None = None, force: bool = False) -> str:
    if (
        os.environ.get("WIFI_SUITE_SKIP_UPDATE_CHECK") == "1"
        and not force
    ):
        return "skipped: disabled for the elevated relaunch"
    if shutil.which("git") is None:
        return "skipped: Git is not installed or is not on PATH"

    project_dir = project_dir or os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    try:
        repo = subprocess.run(
            ["git", "-C", project_dir, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=10)
        if repo.returncode != 0 or repo.stdout.strip() != "true":
            return "not-a-repo: this installation is not a Git working tree"

        before = subprocess.run(
            ["git", "-C", project_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        if before.returncode != 0:
            return f"failed: could not read current Git revision: {_failure_message(before)}"

        result = subprocess.run(
            ["git", "-C", project_dir, "pull", "--ff-only"],
            capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return f"failed: git pull --ff-only: {_failure_message(result)}"

        after = subprocess.run(
            ["git", "-C", project_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        if after.returncode != 0:
            return f"failed: could not verify Git revision: {_failure_message(after)}"

        if before.stdout.strip() != after.stdout.strip():
            return "updated"
        return "up-to-date"
    except (OSError, subprocess.SubprocessError) as error:
        return f"failed: {error}"