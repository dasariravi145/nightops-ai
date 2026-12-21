"""Export sanitized, verifiable session execution evidence without exposing secrets or host paths."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from agents.dashboard_contracts import (
    build_command_center_snapshot,
    render_morning_report_markdown,
)
from agents.proposals import load_proposals_index
from agents.safety import PROTECTED_DIRS, _is_link_or_reparse
from agents.session_accounting import load_sessions_ledger
from integrations.control import ROOT

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SAFE_IN_REPO_EXPORT_ROOTS = frozenset({"runs", "exports", "sandbox"})
_FORBIDDEN_IN_REPO_DIRS = PROTECTED_DIRS | {
    "agents",
    "integrations",
    "dashboard",
    "omega_runtime",
    "tests",
    "specs",
    "tasks",
    "scripts",
    "docs",
    "configs",
    ".github",
}


def _validate_session_id(session_id: str) -> str:
    """Validate session_id against path separators, traversal tokens, and control chars."""
    if (
        not isinstance(session_id, str)
        or ".." in session_id
        or not _SESSION_ID_RE.fullmatch(session_id)
    ):
        raise ValueError("Invalid session_id format.")
    return session_id


def _validate_export_workspace(workspace: Path) -> Path:
    """Validate workspace directory and ensure logs/sessions.json is not symlinked."""
    raw = str(workspace)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe workspace path.")
    if _is_link_or_reparse(workspace):
        raise PermissionError("Symlinked or junction workspace is not allowed.")
    ws = workspace.resolve()
    if not ws.is_dir() or _is_link_or_reparse(ws):
        raise ValueError("Workspace must be an existing directory.")
    logs_dir = ws / "logs"
    sessions_file = logs_dir / "sessions.json"
    if _is_link_or_reparse(logs_dir) or _is_link_or_reparse(sessions_file):
        raise PermissionError("Symlinked logs or session ledger is not allowed.")
    if sessions_file.exists():
        resolved_sessions = sessions_file.resolve()
        if not resolved_sessions.is_relative_to(ws) or not resolved_sessions.is_file():
            raise PermissionError("Session ledger must remain inside workspace.")
    return ws


def _check_no_link_ancestors_under(base: Path, target: Path) -> None:
    """Ensure no existing path segment from base down to target is a symlink or junction."""
    rel = target.relative_to(base)
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.exists() and _is_link_or_reparse(cur):
            raise PermissionError("Symlinks and junctions are not allowed in export path.")


def _validate_export_out_dir(out_dir: Path, ws: Path) -> Path:
    """Enforce traversal, symlink, protected-path, and final-run overwrite protections."""
    raw = str(out_dir)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe export destination path.")
    if _is_link_or_reparse(out_dir):
        raise PermissionError("Symlinked or junction export directory is not allowed.")

    resolved_out = out_dir.resolve()
    if resolved_out.parent == resolved_out:
        raise PermissionError("Cannot export evidence to filesystem root.")
    if resolved_out == Path.home().resolve():
        raise PermissionError("Cannot export evidence directly into home directory.")
    if any(part.lower() in PROTECTED_DIRS for part in resolved_out.parts):
        raise PermissionError("Cannot export evidence into protected directory.")

    # Never allow overwriting historical final-run evidence in workspace or authoritative ROOT
    for base in {ws, ROOT.resolve()}:
        final_run_dir = (base / "runs" / "final-run").resolve()
        if resolved_out == final_run_dir or resolved_out.is_relative_to(final_run_dir):
            raise PermissionError("Refusing to modify or overwrite runs/final-run evidence.")
        if resolved_out.is_relative_to(base):
            if resolved_out == base:
                raise PermissionError("Export destination cannot be workspace root.")
            rel_parts = resolved_out.relative_to(base).parts
            top = rel_parts[0].lower()
            if top in _FORBIDDEN_IN_REPO_DIRS or top not in _SAFE_IN_REPO_EXPORT_ROOTS:
                raise PermissionError("Unsafe export destination inside repository.")
            if len(rel_parts) < 2:
                raise PermissionError("In-repo export must target a named subdirectory.")
            _check_no_link_ancestors_under(base, resolved_out)

    return resolved_out


def _safe_write_export_file(out_root: Path, filename: str, content: str) -> Path:
    """Atomically write an export artifact inside out_root without following symlinks/hardlinks."""
    target = out_root / filename
    if _is_link_or_reparse(target):
        raise PermissionError(f"Refusing symlinked export target: {filename}")
    resolved = target.resolve()
    if not resolved.is_relative_to(out_root) or resolved.parent != out_root:
        raise PermissionError(f"Export file escapes destination directory: {filename}")
    if resolved.exists() and (not resolved.is_file() or resolved.stat().st_nlink != 1):
        raise PermissionError(f"Unsafe existing export target: {filename}")
    tmp = out_root / f".{filename}.nightops.tmp"
    if _is_link_or_reparse(tmp):
        raise PermissionError(f"Refusing symlinked staging target: {tmp.name}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, resolved)
    return resolved


def _sanitize_value(value: Any, ws: Path) -> Any:
    ws_str = str(ws.resolve())
    home_str = str(Path.home().resolve())
    if isinstance(value, str):
        return (
            value.replace(ws_str, "<workspace>")
            .replace(home_str, "~")
            .replace(ws_str.replace("\\", "/"), "<workspace>")
        )
    if isinstance(value, dict):
        return {str(k): _sanitize_value(v, ws) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(v, ws) for v in value]
    return value


def export_session_evidence(
    *,
    session_id: str,
    workspace: Path = ROOT,
    out_dir: Path,
) -> dict[str, Any]:
    """Export sanitized evidence bundle and SHA-256 manifest for one explicit session."""
    safe_sid = _validate_session_id(session_id)
    ws = _validate_export_workspace(workspace)
    safe_out_dir = _validate_export_out_dir(out_dir, ws)

    ledger = load_sessions_ledger(ws / "logs" / "sessions.json")
    sessions = [s for s in ledger.get("sessions", []) if isinstance(s, dict)]
    match = next((s for s in sessions if s.get("session_id") == safe_sid), None)
    if match is None:
        raise ValueError(f"Session ID not found in logs/sessions.json: {safe_sid}")

    snap = build_command_center_snapshot(ws)
    safe_out_dir.mkdir(parents=True, exist_ok=True)

    start_ts = str(match.get("started_at") or "")
    end_ts = str(match.get("stopped_at") or match.get("last_heartbeat") or "")
    raw_events = snap.get("recent_activity") or []
    filtered_events = [
        _sanitize_value(ev, ws)
        for ev in raw_events
        if (not start_ts or str(ev.get("timestamp") or "") >= start_ts[:19])
        and (not end_ts or str(ev.get("timestamp") or "") <= end_ts)
    ]

    files_written: dict[str, Path] = {}

    summary_md = _safe_write_export_file(
        safe_out_dir,
        "execution-summary.md",
        "\n".join([
            "# NIGHTOPS AI — Sanitized Execution Summary",
            "",
            f"- **Session ID:** `{safe_sid}`",
            f"- **Mode:** `{match.get('mode')}`",
            f"- **Process State:** `{match.get('process_state')}`",
            f"- **Completion Reason:** `{match.get('completion_reason')}`",
            f"- **Started At:** `{match.get('started_at')}`",
            f"- **Stopped At:** `{match.get('stopped_at')}`",
            f"- **Measured Active Seconds:** `{match.get('measured_active_seconds')}`",
            f"- **Configured Window Seconds:** `{match.get('configured_duration_seconds')}`",
            "",
        ]),
    )
    files_written["execution-summary.md"] = summary_md

    log_path = _safe_write_export_file(
        safe_out_dir,
        "execution-log.jsonl",
        "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in filtered_events),
    )
    files_written["execution-log.jsonl"] = log_path

    report_md = _safe_write_export_file(
        safe_out_dir,
        "morning-report.md",
        _sanitize_value(render_morning_report_markdown(snap["morning_report"]), ws),
    )
    files_written["morning-report.md"] = report_md

    rec_payload = _sanitize_value(
        {
            "session": match,
            "recovery_center": snap.get("recovery_center"),
            "proposals": load_proposals_index(ws / "logs" / "proposals-index.json"),
        },
        ws,
    )
    rec_path = _safe_write_export_file(
        safe_out_dir,
        "recovery-evidence.json",
        json.dumps(rec_payload, indent=2, sort_keys=True),
    )
    files_written["recovery-evidence.json"] = rec_path

    qual_payload = _sanitize_value(
        {
            "overview_metrics": snap.get("overview_metrics"),
            "local_sonar": (snap.get("security_and_quality") or {}).get("sonar_local"),
            "cloud_sonar": (snap.get("security_and_quality") or {}).get("sonar_cloud"),
        },
        ws,
    )
    qual_path = _safe_write_export_file(
        safe_out_dir,
        "quality-summary.json",
        json.dumps(qual_payload, indent=2, sort_keys=True),
    )
    files_written["quality-summary.json"] = qual_path

    manifest_entries = {
        fname: hashlib.sha256(fpath.read_bytes()).hexdigest()
        for fname, fpath in sorted(files_written.items())
    }
    manifest = {
        "schema_version": 1,
        "session_id": safe_sid,
        "is_six_hour_completed": bool(
            (match.get("measured_active_seconds") or 0) >= 21600
            and match.get("process_state") == "completed"
        ),
        "artifacts_sha256": manifest_entries,
    }
    _safe_write_export_file(
        safe_out_dir,
        "evidence-manifest.json",
        json.dumps(manifest, indent=2, sort_keys=True),
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export sanitized execution evidence for a session ID.")
    parser.add_argument("--session-id", required=True, help="Explicit session ID from logs/sessions.json.")
    parser.add_argument("--workspace", type=Path, default=ROOT, help="Workspace path.")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for evidence bundle.")
    args = parser.parse_args(argv)
    try:
        manifest = export_session_evidence(
            session_id=args.session_id,
            workspace=args.workspace,
            out_dir=args.out_dir,
        )
        print(json.dumps({"ok": True, **manifest}, indent=2, sort_keys=True))
        return 0
    except (ValueError, PermissionError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
