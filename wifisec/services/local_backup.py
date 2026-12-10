"""Validated local backup and restore for settings and scan history."""
import json
import os
import tempfile
from datetime import datetime

from wifisec.services import scan_history, settings

BACKUP_FORMAT = "wifisec-local-backup"
BACKUP_VERSION = 1
MAX_BACKUP_BYTES = 10 * 1024 * 1024
MAX_NETWORKS_PER_SNAPSHOT = 20_000
_SETTING_VALUE_TYPES = (str, int, float, bool, type(None))


class LocalBackupError(Exception):
    """Raised when a local backup is invalid or cannot be read or written."""


def _reject_json_constant(value):
    raise ValueError(f"Unsupported JSON constant: {value}")


def _validate_payload(payload):
    if (
        not isinstance(payload, dict)
        or payload.get("format") != BACKUP_FORMAT
        or type(payload.get("version")) is not int
        or payload["version"] != BACKUP_VERSION
    ):
        raise LocalBackupError("This is not a supported Wi-Fi Security Suite backup.")
    created_at = payload.get("created_at")
    if not isinstance(created_at, str) or len(created_at) > 128:
        raise LocalBackupError("The backup creation time has an invalid format.")

    saved_settings = payload.get("settings")
    if not isinstance(saved_settings, dict):
        raise LocalBackupError("The backup settings have an invalid format.")
    for key, value in saved_settings.items():
        if (
            not isinstance(key, str)
            or len(key) > 100
            or not isinstance(value, _SETTING_VALUE_TYPES)
            or isinstance(value, str) and len(value) > 4096
        ):
            raise LocalBackupError("The backup settings contain invalid values.")
        if key in settings.DEFAULTS and type(value) is not type(settings.DEFAULTS[key]):
            raise LocalBackupError(f"The backup setting '{key}' has an invalid type.")

    history = payload.get("scan_history")
    try:
        scan_history.validate_history(history)
    except scan_history.ScanHistoryError as error:
        raise LocalBackupError(str(error)) from error
    if len(history) > scan_history.MAX_SNAPSHOTS:
        raise LocalBackupError("The backup contains too many scan snapshots.")
    for snapshot in history:
        if (
            set(snapshot) != {"timestamp", "networks"}
            or len(snapshot["timestamp"]) > 128
            or len(snapshot["networks"]) > MAX_NETWORKS_PER_SNAPSHOT
        ):
            raise LocalBackupError("The backup scan history has an invalid format.")
        for network in snapshot["networks"]:
            if set(network) - set(scan_history.NETWORK_FIELDS):
                raise LocalBackupError("The backup contains unsupported network data.")
            if any(
                not isinstance(value, _SETTING_VALUE_TYPES)
                or isinstance(value, str) and len(value) > 2048
                for value in network.values()
            ):
                raise LocalBackupError("The backup contains invalid network data.")
    return payload


def _read_backup(path):
    try:
        with open(path, "rb") as backup_file:
            raw = backup_file.read(MAX_BACKUP_BYTES + 1)
    except OSError as error:
        raise LocalBackupError(f"Could not read backup file: {error}") from error
    if len(raw) > MAX_BACKUP_BYTES:
        raise LocalBackupError("The backup file exceeds the 10 MB size limit.")
    try:
        payload = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeError, ValueError, RecursionError) as error:
        raise LocalBackupError("The backup file is not valid UTF-8 JSON.") from error
    return _validate_payload(payload)


def _serialize(payload):
    try:
        raw = json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise LocalBackupError(
            "Local data contains values that cannot be backed up."
        ) from error
    if len(raw) > MAX_BACKUP_BYTES:
        raise LocalBackupError("The backup exceeds the 10 MB size limit.")
    return raw + b"\n"


def create_backup():
    try:
        history = scan_history.load_history()
    except scan_history.ScanHistoryError as error:
        raise LocalBackupError(str(error)) from error
    payload = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "settings": settings.load_settings(),
        "scan_history": history,
    }
    _validate_payload(payload)
    return _serialize(payload)


def inspect_backup(path):
    """Return a content preview without exposing saved network identifiers."""
    payload = _read_backup(path)
    history = payload["scan_history"]
    return {
        "created_at": payload.get("created_at", "Not recorded"),
        "settings_keys": sorted(payload["settings"]),
        "snapshots": len(history),
        "network_observations": sum(
            len(snapshot["networks"]) for snapshot in history
        ),
    }


def _stage_file(path, content):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=directory,
            prefix=".wifisec_restore_",
            suffix=".tmp",
            delete=False,
        ) as staged_file:
            temporary_path = staged_file.name
            staged_file.write(content)
        return temporary_path
    except OSError:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise


def _read_existing(path):
    try:
        if os.path.getsize(path) > MAX_BACKUP_BYTES:
            raise LocalBackupError("Existing local data exceeds the 10 MB restore limit.")
        with open(path, "rb") as current_file:
            return current_file.read()
    except FileNotFoundError:
        return None


def save_backup(path):
    resolved_path = os.path.normcase(os.path.abspath(path))
    protected_paths = {
        os.path.normcase(os.path.abspath(settings.SETTINGS_FILE)),
        os.path.normcase(os.path.abspath(scan_history.HISTORY_FILE)),
    }
    if resolved_path in protected_paths:
        raise LocalBackupError("Choose a separate file for the backup.")
    raw = create_backup()
    temporary_path = None
    try:
        temporary_path = _stage_file(path, raw)
        os.replace(temporary_path, path)
    except OSError as error:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise LocalBackupError(f"Could not save backup file: {error}") from error
    return path


def restore_backup(path):
    payload = _read_backup(path)
    settings_path = settings.SETTINGS_FILE
    history_path = scan_history.HISTORY_FILE
    contents = {
        settings_path: _serialize(payload["settings"]),
        history_path: _serialize(payload["scan_history"]),
    }

    try:
        originals = {target: _read_existing(target) for target in contents}
    except OSError as error:
        raise LocalBackupError(f"Could not read existing local data: {error}") from error

    staged = {}
    replaced = []
    try:
        for target, content in contents.items():
            staged[target] = _stage_file(target, content)
        for target, temporary_path in staged.items():
            os.replace(temporary_path, target)
            replaced.append(target)
    except OSError as error:
        rollback_errors = []
        for target in reversed(replaced):
            try:
                previous = originals[target]
                if previous is None:
                    try:
                        os.remove(target)
                    except FileNotFoundError:
                        pass
                else:
                    rollback_path = _stage_file(target, previous)
                    try:
                        os.replace(rollback_path, target)
                    finally:
                        if os.path.exists(rollback_path):
                            os.remove(rollback_path)
            except OSError as rollback_error:
                rollback_errors.append(str(rollback_error))
        if rollback_errors:
            detail = "; ".join(rollback_errors)
            raise LocalBackupError(
                f"Restore failed and rollback was incomplete: {detail}"
            ) from error
        raise LocalBackupError(
            f"Could not restore local data; existing files were preserved: {error}"
        ) from error
    finally:
        for temporary_path in staged.values():
            if os.path.exists(temporary_path):
                os.remove(temporary_path)
    return inspect_backup(path)
