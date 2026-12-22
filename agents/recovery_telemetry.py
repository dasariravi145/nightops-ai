"""Bounded, schema-validated recovery telemetry persistence for NIGHTOPS AI."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.audit import sanitize_audit_value
from agents.platform_compat import exclusive_file_lock
from agents.safety import _is_link_or_reparse
from agents.workflow_state import compute_integrity_sha256

RECOVERY_TELEMETRY_SCHEMA_VERSION = 1
MAX_RECOVERY_RUNS = 20
MAX_RECOVERY_TELEMETRY_BYTES = 2 * 1024 * 1024
_TELEMETRY_FILENAME = "recovery-telemetry.json"

RECOVERY_LIFECYCLE_STATES = (
    "ready",
    "running",
    "checkpoint_saved",
    "interrupted",
    "restarting",
    "resuming",
    "verified",
    "failed",
)

RECOVERY_MODES = frozenset({
    "native_omega_offline_recovery",
    "python_subprocess_recovery",
    "mocked_unit_recovery_tests",
})


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _validate_workspace_root(workspace: Path) -> Path:
    raw = str(workspace)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe recovery telemetry workspace path.")
    if _is_link_or_reparse(workspace):
        raise PermissionError("Symlinked or junction recovery telemetry workspace is not allowed.")
    ws_real = Path(os.path.realpath(workspace))
    if not ws_real.is_dir() or ws_real.parent == ws_real:
        raise PermissionError("Recovery telemetry workspace must be a valid non-root directory.")
    return ws_real


def recovery_telemetry_path(workspace: Path) -> Path:
    """Return canonical, symlink-safe recovery telemetry file path inside workspace logs."""
    ws_real = _validate_workspace_root(workspace)
    logs_dir = ws_real / "logs"
    if _is_link_or_reparse(logs_dir):
        raise PermissionError("Symlinked logs directory is not allowed for recovery telemetry.")
    logs_real = Path(os.path.realpath(logs_dir))
    if (
        os.path.commonpath([str(ws_real), str(logs_real)]) != str(ws_real)
        or logs_real.parent != ws_real
    ):
        raise PermissionError("Recovery telemetry logs directory escaped workspace boundary.")
    target = logs_real / _TELEMETRY_FILENAME
    if _is_link_or_reparse(target):
        raise PermissionError("Symlinked recovery telemetry file is not allowed.")
    target_real = Path(os.path.realpath(target))
    if (
        os.path.commonpath([str(ws_real), str(target_real)]) != str(ws_real)
        or target_real.parent != logs_real
        or target_real.name != _TELEMETRY_FILENAME
    ):
        raise PermissionError("Recovery telemetry target escaped logs boundary.")
    return target_real


def empty_recovery_telemetry(
    *,
    exists: bool = False,
    corrupt: bool = False,
    error: str | None = None,
) -> dict[str, Any]:
    """Return a clean empty/fail-closed recovery telemetry envelope."""
    return {
        "schema_version": RECOVERY_TELEMETRY_SCHEMA_VERSION,
        "exists": exists,
        "corrupt": corrupt,
        "error": error,
        "latest": None,
        "runs": [],
    }


def _read_regular_bytes_bounded(path: Path) -> bytes:
    if _is_link_or_reparse(path):
        raise PermissionError("Symlinked recovery telemetry file is not allowed.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Recovery telemetry must be a regular file.")
        if st.st_nlink != 1:
            raise PermissionError("Hardlinked recovery telemetry is not allowed.")
        if st.st_size > MAX_RECOVERY_TELEMETRY_BYTES:
            raise ValueError("Recovery telemetry file exceeds maximum size.")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_RECOVERY_TELEMETRY_BYTES:
                raise ValueError("Recovery telemetry file exceeds maximum size.")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    if _is_link_or_reparse(path.parent):
        raise PermissionError("Symlinked recovery telemetry parent directory is not allowed.")
    path.parent.mkdir(mode=0o700, parents=False, exist_ok=True)
    if _is_link_or_reparse(path):
        raise PermissionError("Refusing to replace symlinked recovery telemetry file.")
    body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    tmp = path.parent / f".{path.stem}.{uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        view = memoryview(body)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    try:
        if _is_link_or_reparse(path):
            raise PermissionError("Refusing to replace symlinked recovery telemetry file.")
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _validate_run_record(run: Any) -> dict[str, Any] | None:
    if not isinstance(run, dict):
        return None
    task_id = run.get("task_id")
    state = run.get("lifecycle_state")
    mode = run.get("recovery_mode")
    if not isinstance(task_id, str) or not task_id.strip():
        return None
    if not isinstance(state, str) or state not in RECOVERY_LIFECYCLE_STATES:
        return None
    if not isinstance(mode, str) or mode not in RECOVERY_MODES:
        return None
    for pid_key in ("original_pid", "restarted_pid"):
        val = run.get(pid_key)
        if val is not None and (type(val) is not int or val <= 0):
            return None
    for seq_key in ("pre_checkpoint_sequence", "post_checkpoint_sequence"):
        val = run.get(seq_key)
        if val is not None and (type(val) is not int or val < 0):
            return None
    dur = run.get("recovery_duration_seconds")
    if dur is not None and (not isinstance(dur, (int, float)) or isinstance(dur, bool) or dur < 0):
        return None
    return sanitize_audit_value(run, max_str=600)


def load_recovery_telemetry(workspace: Path) -> dict[str, Any]:
    """Load and verify bounded recovery telemetry; fail closed on tampering or corruption."""
    try:
        target = recovery_telemetry_path(workspace)
    except PermissionError:
        return empty_recovery_telemetry(
            exists=True,
            corrupt=True,
            error="SymlinkedRecoveryTelemetry",
        )
    if _is_link_or_reparse(target):
        return empty_recovery_telemetry(
            exists=True,
            corrupt=True,
            error="SymlinkedRecoveryTelemetry",
        )
    if not target.is_file():
        return empty_recovery_telemetry(exists=False, corrupt=False)

    try:
        raw_bytes = _read_regular_bytes_bounded(target)
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, PermissionError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return empty_recovery_telemetry(exists=True, corrupt=True, error=type(exc).__name__)

    if not isinstance(raw, dict) or raw.get("schema_version") != RECOVERY_TELEMETRY_SCHEMA_VERSION:
        return empty_recovery_telemetry(
            exists=True,
            corrupt=True,
            error="InvalidRecoveryTelemetrySchema",
        )

    stored_hash = raw.get("integrity_sha256")
    if not isinstance(stored_hash, str) or stored_hash != compute_integrity_sha256(raw):
        return empty_recovery_telemetry(
            exists=True,
            corrupt=True,
            error="RecoveryTelemetryChecksumMismatch",
        )

    raw_runs = raw.get("runs")
    if not isinstance(raw_runs, list):
        return empty_recovery_telemetry(
            exists=True,
            corrupt=True,
            error="InvalidRecoveryRunsList",
        )

    valid_runs: list[dict[str, Any]] = []
    for item in raw_runs[-MAX_RECOVERY_RUNS:]:
        checked = _validate_run_record(item)
        if checked is None:
            return empty_recovery_telemetry(
                exists=True,
                corrupt=True,
                error="MalformedRecoveryRunRecord",
            )
        valid_runs.append(checked)

    latest = raw.get("latest")
    if latest is not None:
        latest_checked = _validate_run_record(latest)
        if latest_checked is None:
            return empty_recovery_telemetry(
                exists=True,
                corrupt=True,
                error="MalformedLatestRecoveryRecord",
            )
        latest = latest_checked
    elif valid_runs:
        latest = valid_runs[-1]

    return {
        "schema_version": RECOVERY_TELEMETRY_SCHEMA_VERSION,
        "exists": True,
        "corrupt": False,
        "error": None,
        "updated_at": raw.get("updated_at"),
        "latest": latest,
        "runs": valid_runs,
    }


def record_recovery_telemetry(workspace: Path, run_record: dict[str, Any]) -> dict[str, Any]:
    """Validate and atomically publish one sanitized recovery telemetry snapshot."""
    checked = _validate_run_record(run_record)
    if checked is None:
        raise ValueError("Invalid recovery telemetry record; refusing to publish.")

    target = recovery_telemetry_path(workspace)
    lock_path = target.with_suffix(".lock")
    now = _utc_now_iso()
    checked.setdefault("updated_at", now)

    with exclusive_file_lock(lock_path, blocking=True):
        existing = load_recovery_telemetry(workspace)
        runs: list[dict[str, Any]] = []
        if not existing.get("corrupt"):
            runs = list(existing.get("runs") or [])

        run_id = checked.get("recovery_id")
        replaced = False
        if isinstance(run_id, str) and run_id:
            for idx, item in enumerate(runs):
                if item.get("recovery_id") == run_id:
                    runs[idx] = checked
                    replaced = True
                    break
        if not replaced:
            runs.append(checked)
        runs = runs[-MAX_RECOVERY_RUNS:]

        payload: dict[str, Any] = {
            "schema_version": RECOVERY_TELEMETRY_SCHEMA_VERSION,
            "updated_at": now,
            "latest": checked,
            "runs": runs,
        }
        payload["integrity_sha256"] = compute_integrity_sha256(payload)
        _atomic_write_json(target, payload)

    return load_recovery_telemetry(workspace)


def is_verified_native_omega_recovery(run: dict[str, Any] | None) -> bool:
    """Return True only when complete unmocked native Omega recovery evidence is verified."""
    if not isinstance(run, dict):
        return False
    if run.get("recovery_mode") != "native_omega_offline_recovery":
        return False
    if run.get("mocked") is True or run.get("verified") is not True:
        return False
    if run.get("lifecycle_state") != "verified":
        return False
    orig_pid = run.get("original_pid")
    rest_pid = run.get("restarted_pid")
    if type(orig_pid) is not int or type(rest_pid) is not int or orig_pid <= 0 or rest_pid <= 0:
        return False
    if orig_pid == rest_pid:
        return False
    if not run.get("termination_confirmed"):
        return False
    pre_seq = run.get("pre_checkpoint_sequence")
    post_seq = run.get("post_checkpoint_sequence")
    if type(pre_seq) is not int or type(post_seq) is not int or post_seq <= pre_seq:
        return False
    if not run.get("no_duplicate_stage_execution"):
        return False
    return bool(run.get("interrupted_at") and run.get("resumed_at"))
