"""Export sanitized, verifiable session execution evidence without exposing secrets or host paths."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from agents.dashboard_contracts import (
    build_command_center_snapshot,
    render_morning_report_markdown,
)
from agents.proposals import load_proposals_index
from agents.session_accounting import load_sessions_ledger
from integrations.control import ROOT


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
    ws = workspace.resolve()
    ledger = load_sessions_ledger(ws / "logs" / "sessions.json")
    sessions = [s for s in ledger.get("sessions", []) if isinstance(s, dict)]
    match = next((s for s in sessions if s.get("session_id") == session_id), None)
    if match is None:
        raise ValueError(f"Session ID not found in logs/sessions.json: {session_id}")

    snap = build_command_center_snapshot(ws)
    out_dir.mkdir(parents=True, exist_ok=True)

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

    summary_md = out_dir / "execution-summary.md"
    summary_md.write_text(
        "\n".join([
            "# NIGHTOPS AI — Sanitized Execution Summary",
            "",
            f"- **Session ID:** `{session_id}`",
            f"- **Mode:** `{match.get('mode')}`",
            f"- **Process State:** `{match.get('process_state')}`",
            f"- **Completion Reason:** `{match.get('completion_reason')}`",
            f"- **Started At:** `{match.get('started_at')}`",
            f"- **Stopped At:** `{match.get('stopped_at')}`",
            f"- **Measured Active Seconds:** `{match.get('measured_active_seconds')}`",
            f"- **Configured Window Seconds:** `{match.get('configured_duration_seconds')}`",
            "",
        ]),
        encoding="utf-8",
    )
    files_written["execution-summary.md"] = summary_md

    log_path = out_dir / "execution-log.jsonl"
    log_path.write_text(
        "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in filtered_events),
        encoding="utf-8",
    )
    files_written["execution-log.jsonl"] = log_path

    report_md = out_dir / "morning-report.md"
    report_md.write_text(
        _sanitize_value(render_morning_report_markdown(snap["morning_report"]), ws),
        encoding="utf-8",
    )
    files_written["morning-report.md"] = report_md

    rec_path = out_dir / "recovery-evidence.json"
    rec_payload = _sanitize_value(
        {
            "session": match,
            "recovery_center": snap.get("recovery_center"),
            "proposals": load_proposals_index(ws / "logs" / "proposals-index.json"),
        },
        ws,
    )
    rec_path.write_text(json.dumps(rec_payload, indent=2, sort_keys=True), encoding="utf-8")
    files_written["recovery-evidence.json"] = rec_path

    qual_path = out_dir / "quality-summary.json"
    qual_payload = _sanitize_value(
        {
            "overview_metrics": snap.get("overview_metrics"),
            "local_sonar": (snap.get("security_and_quality") or {}).get("sonar_local"),
            "cloud_sonar": (snap.get("security_and_quality") or {}).get("sonar_cloud"),
        },
        ws,
    )
    qual_path.write_text(json.dumps(qual_payload, indent=2, sort_keys=True), encoding="utf-8")
    files_written["quality-summary.json"] = qual_path

    manifest_entries = {
        fname: hashlib.sha256(fpath.read_bytes()).hexdigest()
        for fname, fpath in sorted(files_written.items())
    }
    manifest = {
        "schema_version": 1,
        "session_id": session_id,
        "is_six_hour_completed": bool(
            (match.get("measured_active_seconds") or 0) >= 21600
            and match.get("process_state") == "completed"
        ),
        "artifacts_sha256": manifest_entries,
    }
    manifest_path = out_dir / "evidence-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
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
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
