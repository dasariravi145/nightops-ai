"""Bounded crash-safe multi-file transaction journal with integrity checks."""

import base64
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.change_validator import FORBIDDEN_CHANGE_PATHS
from agents.contracts import ApprovedScope
from agents.platform_compat import exclusive_file_lock
from agents.safety import safe_target

MAX_TX_FILES = 5
TX_PHASES = (
    "prepared",
    "applying",
    "applied",
    "verified",
    "committed",
    "rolling_back",
    "rolled_back",
)


class TransactionError(RuntimeError):
    """Base error for transactional filesystem operations."""


class TransactionCorruptionError(TransactionError):
    """Raised when transaction journal JSON or checksum is corrupt."""


class TransactionConflictError(TransactionError):
    """Raised when unexpected external file modifications prevent safe recovery."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_journal_sha256(data: dict[str, Any]) -> str:
    body = {k: v for k, v in data.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _atomic_write_bytes(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.nightops.tmp")
    with tmp.open("wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    tmp.replace(target)


class TransactionJournal:
    """Crash-safe bounded multi-file journal supporting restore and reconciliation.

    Note: per-file atomic replace prevents partial single-file writes, while multi-file
    atomicity across crashes is enforced through durable phase transitions and recovery.
    """

    def __init__(self, workspace: Path, journal_file: Path | None = None) -> None:
        self.workspace = workspace.resolve()
        self.journal_file = journal_file or (self.workspace / "logs" / "tx-journal.json")
        self.lock_file = self.journal_file.with_suffix(".lock")

    def has_unresolved(self) -> bool:
        return self.journal_file.exists()

    def load(self) -> dict[str, Any]:
        """Load and validate journal JSON and integrity checksum (fail-closed)."""
        if not self.journal_file.exists():
            raise FileNotFoundError("No active transaction journal.")
        try:
            data = json.loads(self.journal_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TransactionCorruptionError("Corrupted transaction journal JSON.") from exc

        if not isinstance(data, dict):
            raise TransactionCorruptionError("Transaction journal must be a JSON object.")
        for key in ("schema_version", "task_id", "session_id", "phase", "entries"):
            if key not in data:
                raise TransactionCorruptionError(f"Transaction journal missing '{key}'.")
        if data.get("phase") not in TX_PHASES:
            raise TransactionCorruptionError("Transaction journal has invalid phase.")
        if not isinstance(data.get("entries"), list) or not data["entries"]:
            raise TransactionCorruptionError("Transaction journal entries must be non-empty.")

        stored = data.get("integrity_sha256")
        if not isinstance(stored, str) or stored != _compute_journal_sha256(data):
            raise TransactionCorruptionError("Transaction journal integrity checksum mismatch.")

        for entry in data["entries"]:
            if not isinstance(entry, dict) or not entry.get("path"):
                raise TransactionCorruptionError("Malformed entry in transaction journal.")
            safe_target(str(self.workspace), str(entry["path"]))
            if str(entry["path"]) in FORBIDDEN_CHANGE_PATHS:
                raise TransactionCorruptionError("Forbidden path in transaction journal.")

        return data

    def _save_unlocked(self, data: dict[str, Any]) -> dict[str, Any]:
        data["updated_at"] = datetime.now(UTC).isoformat()
        data["integrity_sha256"] = _compute_journal_sha256(data)
        encoded = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write_bytes(self.journal_file, encoded)
        return data

    def prepare(
        self,
        *,
        task_id: str,
        session_id: str,
        scope: ApprovedScope,
        proposed_contents: dict[str, str],
    ) -> dict[str, Any]:
        """Validate scope and persist original file snapshots before any mutation."""
        scope.validate()
        if not scope.approved_by_human:
            raise PermissionError("Human approval is required to prepare live transactions.")
        if not proposed_contents or len(proposed_contents) > MAX_TX_FILES:
            raise ValueError(f"Transaction file count must be between 1 and {MAX_TX_FILES}.")

        with exclusive_file_lock(self.lock_file, blocking=True):
            if self.journal_file.exists():
                raise TransactionError("Unresolved transaction journal already exists.")

            canonical_allowed = {
                safe_target(str(self.workspace), rel)
                .resolve()
                .relative_to(self.workspace)
                .as_posix()
                for rel in scope.allowed_files
            }

            entries: list[dict[str, Any]] = []
            for raw_path in sorted(proposed_contents):
                target = safe_target(str(self.workspace), raw_path)
                rel_posix = target.resolve().relative_to(self.workspace).as_posix()
                if rel_posix not in canonical_allowed:
                    raise PermissionError(f"File outside approved scope: {rel_posix}")
                if rel_posix in FORBIDDEN_CHANGE_PATHS:
                    raise PermissionError(f"Protected path rejected: {rel_posix}")

                new_bytes = proposed_contents[raw_path].encode("utf-8")
                existed = target.exists()
                if existed:
                    if not target.is_file() or target.is_symlink() or target.stat().st_nlink != 1:
                        raise PermissionError(f"Unsafe target file state: {rel_posix}")
                    orig_bytes = target.read_bytes()
                    orig_sha = _sha256_bytes(orig_bytes)
                    orig_b64 = base64.b64encode(orig_bytes).decode("ascii")
                else:
                    orig_sha = None
                    orig_b64 = None

                entries.append(
                    {
                        "path": rel_posix,
                        "existed_before": existed,
                        "original_sha256": orig_sha,
                        "original_b64": orig_b64,
                        "proposed_sha256": _sha256_bytes(new_bytes),
                        "file_status": "pending",
                    }
                )

            now = datetime.now(UTC).isoformat()
            payload = {
                "schema_version": 1,
                "task_id": task_id,
                "session_id": session_id,
                "phase": "prepared",
                "created_at": now,
                "updated_at": now,
                "entries": entries,
            }
            return self._save_unlocked(payload)

    def apply_changes(self, proposed_contents: dict[str, str]) -> dict[str, Any]:
        """Durably transition to applying and write each approved file atomically."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self.load()
            if data["phase"] != "prepared":
                raise TransactionError(f"Cannot apply from phase '{data['phase']}'.")

            normalized_map = {
                safe_target(str(self.workspace), k)
                .resolve()
                .relative_to(self.workspace)
                .as_posix(): v
                for k, v in proposed_contents.items()
            }

            data["phase"] = "applying"
            data = self._save_unlocked(data)

            for entry in data["entries"]:
                rel = entry["path"]
                target = safe_target(str(self.workspace), rel)
                new_bytes = normalized_map[rel].encode("utf-8")
                if _sha256_bytes(new_bytes) != entry["proposed_sha256"]:
                    raise TransactionConflictError(f"Proposed content hash mismatch for {rel}.")

                if entry["existed_before"]:
                    if not target.is_file() or _sha256_bytes(target.read_bytes()) != (
                        entry["original_sha256"]
                    ):
                        raise TransactionConflictError(
                            f"External modification detected before apply for {rel}."
                        )
                elif target.exists():
                    raise TransactionConflictError(f"Unexpected existing file at {rel}.")

                _atomic_write_bytes(target, new_bytes)
                entry["file_status"] = "applied"
                data = self._save_unlocked(data)

            data["phase"] = "applied"
            return self._save_unlocked(data)

    def mark_verified(self) -> dict[str, Any]:
        """Mark transaction verified after tests and security checks succeed."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self.load()
            if data["phase"] != "applied":
                raise TransactionError(f"Cannot mark verified from phase '{data['phase']}'.")
            data["phase"] = "verified"
            return self._save_unlocked(data)

    def mark_committed(self) -> dict[str, Any]:
        """Durably commit verified changes before journal cleanup."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self.load()
            if data["phase"] not in {"applied", "verified"}:
                raise TransactionError(f"Cannot commit from phase '{data['phase']}'.")
            for entry in data["entries"]:
                target = safe_target(str(self.workspace), entry["path"])
                if not target.is_file() or _sha256_bytes(target.read_bytes()) != (
                    entry["proposed_sha256"]
                ):
                    raise TransactionConflictError(
                        f"Target hash mismatch before commit for {entry['path']}."
                    )
            data["phase"] = "committed"
            return self._save_unlocked(data)

    def clear(self) -> None:
        """Remove journal only after committed or verified recovery."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            self.journal_file.unlink(missing_ok=True)

    def recover(self) -> dict[str, Any]:
        """Recover incomplete or uncleaned transactions fail-closed."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            if not self.journal_file.exists():
                return {"recovered": False, "action": "none", "restored_files": []}

            data = self.load()
            phase = data["phase"]

            if phase == "committed":
                # Commit already durable; verify all files match proposed hashes then clean up.
                for entry in data["entries"]:
                    target = safe_target(str(self.workspace), entry["path"])
                    if not target.is_file() or _sha256_bytes(target.read_bytes()) != (
                        entry["proposed_sha256"]
                    ):
                        raise TransactionConflictError(
                            f"Committed file modified unexpectedly: {entry['path']}"
                        )
                self.journal_file.unlink(missing_ok=True)
                return {
                    "recovered": True,
                    "action": "finalized_committed_cleanup",
                    "task_id": data["task_id"],
                    "session_id": data["session_id"],
                    "restored_files": [],
                    "removed_created_files": [],
                }

            # Roll back prepared / applying / applied / verified / rolling_back transactions
            if phase != "rolling_back":
                data["phase"] = "rolling_back"
                data = self._save_unlocked(data)

            restored: list[str] = []
            removed_created: list[str] = []

            for entry in data["entries"]:
                rel = entry["path"]
                target = safe_target(str(self.workspace), rel)
                if entry["existed_before"]:
                    if not target.is_file():
                        raise TransactionConflictError(
                            f"Expected file missing during rollback: {rel}"
                        )
                    current_sha = _sha256_bytes(target.read_bytes())
                    if current_sha not in {entry["original_sha256"], entry["proposed_sha256"]}:
                        raise TransactionConflictError(
                            f"Unexpected external modification on {rel}; preserving journal."
                        )
                    if current_sha != entry["original_sha256"]:
                        orig_bytes = base64.b64decode(entry["original_b64"])
                        _atomic_write_bytes(target, orig_bytes)
                        if _sha256_bytes(target.read_bytes()) != entry["original_sha256"]:
                            raise TransactionError(f"Restoration checksum mismatch for {rel}.")
                        restored.append(rel)
                else:
                    if target.exists():
                        if not target.is_file() or _sha256_bytes(target.read_bytes()) != (
                            entry["proposed_sha256"]
                        ):
                            raise TransactionConflictError(
                                f"Refusing to delete externally modified new file: {rel}"
                            )
                        target.unlink()
                        removed_created.append(rel)

                entry["file_status"] = "restored"

            data["phase"] = "rolled_back"
            self._save_unlocked(data)
            self.journal_file.unlink(missing_ok=True)
            return {
                "recovered": True,
                "action": "rolled_back",
                "prior_phase": phase,
                "task_id": data["task_id"],
                "session_id": data["session_id"],
                "restored_files": restored,
                "removed_created_files": removed_created,
            }
