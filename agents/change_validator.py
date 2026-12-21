"""Controlled diff, syntax, secret, and scope validation for Tirion changes."""

import ast
import difflib
import hashlib
import re
from pathlib import Path
from typing import Any

from agents.contracts import ApprovedScope
from agents.issue_prioritizer import QUALITY_GATE_CONFIG_PATHS, SECURITY_SENSITIVE_PATHS
from agents.reviewer import SECRET_PATTERNS, Reviewer
from agents.safety import PROTECTED_DIRS, PROTECTED_SUFFIXES, safe_target

MAX_FILE_BYTES = 262_144
MAX_DIFF_BYTES = 32_768
MAX_CHANGED_LINES = 400

FORBIDDEN_CHANGE_PATHS = SECURITY_SENSITIVE_PATHS | QUALITY_GATE_CONFIG_PATHS

EXTRA_SECRET_PATTERNS = (
    *SECRET_PATTERNS,
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bsqu_[0-9a-f]{20,}\b"),
)


def _is_forbidden_path(rel_posix: str) -> bool:
    if rel_posix in FORBIDDEN_CHANGE_PATHS:
        return True
    path_obj = Path(rel_posix)
    if any(part.lower() in PROTECTED_DIRS for part in path_obj.parts):
        return True
    if any(part.lower().startswith(".env") for part in path_obj.parts):
        return True
    return path_obj.suffix.lower() in PROTECTED_SUFFIXES


def _has_secret_material(text: str) -> bool:
    return any(pattern.search(text) for pattern in EXTRA_SECRET_PATTERNS)


def snapshot_approved_files(
    workspace: Path,
    allowed_files: tuple[str, ...],
) -> dict[str, bytes]:
    """Read and validate regular non-symlink, non-hardlinked approved source files."""
    root = workspace.resolve()
    if not root.is_dir():
        raise ValueError("Workspace directory does not exist.")
    if not allowed_files:
        raise ValueError("At least one approved file is required.")

    snapshot: dict[str, bytes] = {}
    for rel in allowed_files:
        target = safe_target(str(root), rel)
        rel_posix = target.resolve().relative_to(root).as_posix()
        if _is_forbidden_path(rel_posix):
            raise PermissionError(f"Protected or forbidden file in scope: {rel_posix}")
        if not target.is_file():
            raise FileNotFoundError(f"Approved file does not exist: {rel_posix}")
        if target.is_symlink():
            raise PermissionError(f"Symlink rejected: {rel_posix}")
        if target.stat().st_nlink != 1:
            raise PermissionError(f"Hard-linked file rejected: {rel_posix}")
        data = target.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"Approved file exceeds size limit: {rel_posix}")
        snapshot[rel_posix] = data
    return snapshot


def validate_isolated_changes(
    original_workspace: Path,
    isolated_workspace: Path,
    scope: ApprovedScope,
    baseline_snapshot: dict[str, bytes],
) -> dict[str, Any]:
    """Verify isolated workspace edits strictly honor scope, syntax, and security rules."""
    scope.validate()
    orig_root = original_workspace.resolve()
    iso_root = isolated_workspace.resolve()

    canonical_allowed = {
        safe_target(str(orig_root), rel).resolve().relative_to(orig_root).as_posix()
        for rel in scope.allowed_files
    }
    for rel_posix in canonical_allowed:
        if _is_forbidden_path(rel_posix):
            return _rejected(f"Forbidden path in scope: {rel_posix}")

    # Verify original workspace was not unexpectedly modified out-of-band
    for rel_posix, orig_bytes in baseline_snapshot.items():
        orig_file = orig_root / rel_posix
        if not orig_file.is_file() or orig_file.read_bytes() != orig_bytes:
            return _rejected(f"Original workspace mutated unexpectedly for {rel_posix}.")

    # Walk isolated workspace and reject any unexpected file creation, symlink, or hardlink
    observed_files: set[str] = set()
    for candidate in iso_root.rglob("*"):
        if candidate.is_symlink():
            return _rejected(f"Symlink detected in isolated workspace: {candidate.name}")
        if candidate.is_dir():
            continue
        rel_posix = candidate.relative_to(iso_root).as_posix()
        if _is_forbidden_path(rel_posix):
            return _rejected(f"Protected path touched in isolated workspace: {rel_posix}")
        if rel_posix not in canonical_allowed:
            return _rejected(f"Unexpected file created outside approved scope: {rel_posix}")
        if candidate.stat().st_nlink != 1:
            return _rejected(f"Hard-linked file rejected: {rel_posix}")
        observed_files.add(rel_posix)

    missing_files = sorted(canonical_allowed - observed_files)
    if missing_files:
        return _rejected(f"Approved file deleted in isolated workspace: {missing_files[0]}")

    changed_files: list[str] = []
    unchanged_files: list[str] = []
    diffs: dict[str, str] = {}
    proposed_contents: dict[str, str] = {}
    total_added = 0
    total_removed = 0
    total_diff_bytes = 0
    syntax_checked: list[str] = []

    for rel_posix in sorted(canonical_allowed):
        iso_file = iso_root / rel_posix
        new_bytes = iso_file.read_bytes()
        if b"\x00" in new_bytes:
            return _rejected(f"Binary content rejected in {rel_posix}.")
        if len(new_bytes) > MAX_FILE_BYTES:
            return _rejected(f"Modified file exceeds maximum bytes: {rel_posix}")

        try:
            new_text = new_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return _rejected(f"Non-UTF-8 content rejected in {rel_posix}.")

        if _has_secret_material(new_text):
            return _rejected(f"Possible credential material detected in {rel_posix}.")

        orig_bytes = baseline_snapshot[rel_posix]
        if new_bytes == orig_bytes:
            unchanged_files.append(rel_posix)
            continue

        orig_text = orig_bytes.decode("utf-8", errors="replace")
        if rel_posix.endswith(".py"):
            try:
                ast.parse(new_text, filename=rel_posix)
            except SyntaxError as exc:
                return _rejected(f"Python syntax error in {rel_posix}: {exc.msg}")
            syntax_checked.append(rel_posix)

        diff_lines = list(
            difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f"a/{rel_posix}",
                tofile=f"b/{rel_posix}",
            )
        )
        diff_text = "".join(diff_lines)
        total_diff_bytes += len(diff_text.encode("utf-8"))
        for line in diff_lines:
            if line.startswith("+") and not line.startswith("+++"):
                total_added += 1
            elif line.startswith("-") and not line.startswith("---"):
                total_removed += 1

        if total_diff_bytes > MAX_DIFF_BYTES or (total_added + total_removed) > MAX_CHANGED_LINES:
            return _rejected("Diff exceeds maximum permitted size or line count.")

        changed_files.append(rel_posix)
        diffs[rel_posix] = diff_text
        proposed_contents[rel_posix] = new_text

    review = Reviewer().review(str(iso_root), changed_files) if changed_files else {
        "agent": "reviewer",
        "files_reviewed": 0,
        "findings": [],
        "status": "review_passed",
        "approval": False,
    }
    if review["status"] != "review_passed":
        return _rejected(f"Security review flagged changes: {review['findings']}")

    baseline_hashes = {
        rel_posix: hashlib.sha256(orig_bytes).hexdigest()
        for rel_posix, orig_bytes in sorted(baseline_snapshot.items())
    }
    proposed_hashes = {
        rel_posix: hashlib.sha256(proposed_contents[rel_posix].encode("utf-8")).hexdigest()
        for rel_posix in changed_files
    }
    diff_bundle = "\n".join(diffs[p] for p in changed_files)
    return {
        "valid": True,
        "rejection_reason": None,
        "changed_files": changed_files,
        "unchanged_files": unchanged_files,
        "diffs": diffs,
        "proposed_contents": proposed_contents,
        "baseline_hashes": baseline_hashes,
        "proposed_hashes": proposed_hashes,
        "syntax_checked": syntax_checked,
        "review": review,
        "diff_summary": {
            "files_changed": len(changed_files),
            "lines_added": total_added,
            "lines_removed": total_removed,
            "diff_bytes": total_diff_bytes,
            "diff_sha256": hashlib.sha256(diff_bundle.encode("utf-8")).hexdigest(),
        },
    }


def _rejected(reason: str) -> dict[str, Any]:
    return {
        "valid": False,
        "rejection_reason": reason,
        "changed_files": [],
        "unchanged_files": [],
        "diffs": {},
        "proposed_contents": {},
        "syntax_checked": [],
        "review": {"status": "review_flagged", "approval": False, "findings": [reason]},
        "diff_summary": {
            "files_changed": 0,
            "lines_added": 0,
            "lines_removed": 0,
            "diff_bytes": 0,
            "diff_sha256": "",
        },
    }
