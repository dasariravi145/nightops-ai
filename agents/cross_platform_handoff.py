"""Verified, credential-free cross-platform handoff between Omega (WSL) and Tirion (Windows)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.audit import record_structured_event
from agents.change_validator import snapshot_approved_files
from agents.contracts import ApprovedScope
from agents.platform_compat import resolve_isolated_tirion_home
from agents.proposals import verify_and_create_proposal
from agents.safety import _is_link_or_reparse, safe_target
from agents.workflow_state import compute_integrity_sha256
from integrations.budget import record_usage_outcome, reserve_unified
from integrations.tirion_worker import IsolatedTirionWorker, TirionTaskRequest

HANDOFF_SCHEMA_VERSION = 1
MAX_HANDOFF_MODEL_REQUESTS = 6
HANDOFF_HMAC_ENV = "NIGHTSHIFT_HANDOFF_HMAC_KEY"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _resolve_hmac_secret(
    *,
    hmac_key: bytes | str | None = None,
    auth_key_file: Path | None = None,
) -> bytes | None:
    if hmac_key is not None:
        raw = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
        if not raw:
            raise ValueError("Handoff HMAC key cannot be empty.")
        return raw
    if auth_key_file is not None:
        if _is_link_or_reparse(auth_key_file) or not auth_key_file.is_file():
            raise FileNotFoundError("Handoff HMAC key file missing or symlinked.")
        raw = auth_key_file.read_bytes().strip()
        if not raw:
            raise ValueError("Handoff HMAC key file is empty.")
        return raw
    env_val = os.environ.get(HANDOFF_HMAC_ENV, "")
    if env_val.strip():
        return env_val.strip().encode("utf-8")
    return None


def _compute_envelope_hmac(payload: dict[str, Any], secret: bytes) -> str:
    body = {
        k: v
        for k, v in payload.items()
        if k not in {"integrity_sha256", "auth_hmac_sha256"}
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _seal_envelope(payload: dict[str, Any], secret: bytes | None) -> dict[str, Any]:
    sealed = {
        k: v
        for k, v in payload.items()
        if k not in {"integrity_sha256", "auth_hmac_sha256"}
    }
    if secret is not None:
        sealed["auth_scheme"] = "hmac-sha256"
        sealed["auth_hmac_sha256"] = _compute_envelope_hmac(sealed, secret)
    else:
        sealed["auth_scheme"] = "sha256-integrity-only"
    sealed["integrity_sha256"] = compute_integrity_sha256(sealed)
    return sealed


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _read_verified_envelope(
    path: Path,
    *,
    expected_kind: str,
    secret: bytes | None = None,
    require_hmac: bool = False,
) -> dict[str, Any]:
    if _is_link_or_reparse(path) or not path.is_file():
        raise FileNotFoundError(f"Handoff file missing or symlinked: {path.name}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("Handoff payload must be a JSON object.")
    if raw.get("schema_version") != HANDOFF_SCHEMA_VERSION or raw.get("kind") != expected_kind:
        raise ValueError(f"Invalid handoff schema/kind for {expected_kind}.")
    stored = raw.get("integrity_sha256")
    if not isinstance(stored, str) or stored != compute_integrity_sha256(raw):
        raise ValueError(f"Handoff integrity checksum mismatch for {expected_kind}.")
    stored_hmac = raw.get("auth_hmac_sha256")
    if require_hmac or stored_hmac is not None or raw.get("auth_scheme") == "hmac-sha256":
        if secret is None:
            raise PermissionError(
                f"Handoff HMAC authentication key missing for authenticated {expected_kind}."
            )
        if not isinstance(stored_hmac, str):
            raise PermissionError(f"Missing auth_hmac_sha256 tag on {expected_kind}.")
        expected_hmac = _compute_envelope_hmac(raw, secret)
        if not hmac.compare_digest(expected_hmac, stored_hmac):
            raise PermissionError(f"Handoff HMAC authentication mismatch for {expected_kind}.")
    return raw


def prepare_cross_platform_tirion_handoff(
    *,
    workspace: Path,
    repo_id: str,
    task_id: str,
    finding_id: str,
    workflow_run_id: str,
    session_id: str,
    allowed_files: tuple[str, ...],
    instructions: str,
    issue_context_fenced: str,
    request_path: Path,
    max_model_requests: int = 3,
    timeout_seconds: int = 120,
    reserve_budget: bool = True,
    hmac_key: bytes | str | None = None,
    auth_key_file: Path | None = None,
    require_hmac: bool = False,
) -> dict[str, Any]:
    """Build integrity-bound, credential-free handoff envelope and reserve 1 Tirion slot."""
    ws = workspace.resolve()
    if (
        type(max_model_requests) is not int
        or not 1 <= max_model_requests <= MAX_HANDOFF_MODEL_REQUESTS
    ):
        raise ValueError(
            f"Authorized live Tirion handoff requires 1 <= max_model_requests <= {MAX_HANDOFF_MODEL_REQUESTS}."
        )
    secret = _resolve_hmac_secret(hmac_key=hmac_key, auth_key_file=auth_key_file)
    if require_hmac and secret is None:
        raise PermissionError("HMAC key is required when require_hmac=True.")
    if not allowed_files:
        raise PermissionError("Explicit allowed_files required for cross-platform handoff.")
    if not workflow_run_id.strip() or not finding_id.strip():
        raise ValueError("workflow_run_id and finding_id are required for handoff correlation.")

    baseline_bytes = snapshot_approved_files(ws, allowed_files)
    baseline_hashes = {
        rel: hashlib.sha256(raw).hexdigest()
        for rel, raw in baseline_bytes.items()
    }

    if reserve_budget:
        reserve_unified(
            "tirion",
            task_id=task_id,
            session_id=session_id,
            requested_model_steps=max_model_requests,
        )

    handoff_id = f"hnd-{task_id}-{uuid4().hex[:8]}"
    envelope: dict[str, Any] = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "kind": "tirion_handoff_request",
        "handoff_id": handoff_id,
        "replay_nonce": uuid4().hex,
        "created_at": _utc_now_iso(),
        "repo_id": repo_id,
        "task_id": task_id,
        "finding_id": finding_id,
        "workflow_run_id": workflow_run_id,
        "session_id": session_id,
        "allowed_files": sorted(baseline_hashes.keys()),
        "baseline_hashes": baseline_hashes,
        "max_model_requests": max_model_requests,
        "timeout_seconds": timeout_seconds,
        "instructions": instructions,
        "issue_context_fenced": issue_context_fenced,
        "credentials_included": False,
    }
    envelope = _seal_envelope(envelope, secret)
    _atomic_write_json(request_path, envelope)
    return envelope


def execute_windows_tirion_handoff(
    *,
    request_path: Path,
    workspace: Path,
    result_path: Path,
    worker: IsolatedTirionWorker | None = None,
    require_windows: bool = True,
    hmac_key: bytes | str | None = None,
    auth_key_file: Path | None = None,
    require_hmac: bool = False,
    tirion_home: Path | str | None = None,
    require_isolated_tirion_home: bool = True,
) -> dict[str, Any]:
    """Execute one bounded Tirion task on Windows native host from a verified handoff."""
    if require_windows and os.name != "nt":
        raise PermissionError("Cross-platform Tirion handoff execution is restricted to Windows host.")
    if result_path.exists():
        raise PermissionError(f"Refusing replay/overwrite of existing handoff result: {result_path.name}")

    secret = _resolve_hmac_secret(hmac_key=hmac_key, auth_key_file=auth_key_file)
    req_doc = _read_verified_envelope(
        request_path,
        expected_kind="tirion_handoff_request",
        secret=secret,
        require_hmac=require_hmac,
    )
    if req_doc.get("credentials_included") is not False:
        raise ValueError("Handoff request must never carry credentials.")

    ws = workspace.resolve()
    bound_home = resolve_isolated_tirion_home(
        tirion_home,
        require=require_isolated_tirion_home,
        forbidden_roots=(ws,),
    )
    allowed_files = tuple(str(f) for f in req_doc["allowed_files"])
    baseline_bytes = snapshot_approved_files(ws, allowed_files)
    current_hashes = {
        rel: hashlib.sha256(raw).hexdigest()
        for rel, raw in baseline_bytes.items()
    }
    if current_hashes != req_doc["baseline_hashes"]:
        raise ValueError("Baseline file hash drift detected before Tirion handoff execution.")

    scope = ApprovedScope(
        workspace=str(ws),
        allowed_files=allowed_files,
        allowed_operations=("read", "propose_patch"),
        requires_human_approval=True,
        approved_by_human=False,
    )
    task_req = TirionTaskRequest(
        task_id=str(req_doc["task_id"]),
        session_id=str(req_doc["session_id"]),
        scope=scope,
        instructions=str(req_doc["instructions"]),
        issue_context_fenced=str(req_doc.get("issue_context_fenced") or ""),
        max_model_requests=int(req_doc["max_model_requests"]),
        timeout_seconds=int(req_doc["timeout_seconds"]),
    )
    iso_worker = worker or IsolatedTirionWorker(
        tirion_home=bound_home,
        require_isolated_tirion_home=require_isolated_tirion_home,
    )
    raw_outcome = iso_worker.run_task(task_req, manage_budget=False)

    validation = raw_outcome.get("validation") or {}
    proposed_contents = dict(validation.get("proposed_contents") or {})
    proposed_hashes = {
        rel: _sha256_text(content)
        for rel, content in proposed_contents.items()
    }
    tirion_meta = dict(raw_outcome.get("tirion_meta") or {})
    res_envelope: dict[str, Any] = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "kind": "tirion_handoff_result",
        "handoff_id": req_doc["handoff_id"],
        "replay_nonce": req_doc["replay_nonce"],
        "repo_id": req_doc["repo_id"],
        "task_id": req_doc["task_id"],
        "finding_id": req_doc["finding_id"],
        "workflow_run_id": req_doc["workflow_run_id"],
        "session_id": req_doc["session_id"],
        "status": raw_outcome.get("status"),
        "failure_category": raw_outcome.get("failure_category"),
        "exit_code": raw_outcome.get("exit_code"),
        "worker_pid": raw_outcome.get("worker_pid"),
        "started_at": raw_outcome.get("started_at"),
        "completed_at": raw_outcome.get("completed_at"),
        "duration_seconds": raw_outcome.get("duration_seconds"),
        "tirion_session_id": tirion_meta.get("tirion_session_id"),
        "model_steps": int(tirion_meta.get("model_steps") or 0),
        "tirion_meta": tirion_meta,
        "baseline_hashes": dict(req_doc["baseline_hashes"]),
        "changed_files": list(validation.get("changed_files") or []),
        "proposed_contents": proposed_contents,
        "proposed_hashes": proposed_hashes,
        "diffs": dict(validation.get("diffs") or {}),
        "diff_summary": dict(validation.get("diff_summary") or {}),
        "incomplete_provenance": bool(validation.get("incomplete_provenance", False)),
        "isolated_tirion_home_bound": bound_home is not None,
        "isolation_limitations": raw_outcome.get("isolation_limitations"),
        "executed_platform": os.name,
    }
    res_envelope = _seal_envelope(res_envelope, secret)
    _atomic_write_json(result_path, res_envelope)
    return res_envelope


def finalize_cross_platform_tirion_handoff(
    *,
    request_path: Path,
    result_path: Path,
    task: dict[str, Any],
    workspace: Path,
    audit_workspace: Path | None = None,
    isolated_checker: Any = None,
    settle_budget: bool = True,
    hmac_key: bytes | str | None = None,
    auth_key_file: Path | None = None,
    require_hmac: bool = False,
) -> dict[str, Any]:
    """Validate Windows handoff result, settle Ubuntu ledger, and stage verified proposal."""
    ws = workspace.resolve()
    audit_ws = (audit_workspace or ws).resolve()
    secret = _resolve_hmac_secret(hmac_key=hmac_key, auth_key_file=auth_key_file)
    req_doc = _read_verified_envelope(
        request_path,
        expected_kind="tirion_handoff_request",
        secret=secret,
        require_hmac=require_hmac,
    )
    res_doc = _read_verified_envelope(
        result_path,
        expected_kind="tirion_handoff_result",
        secret=secret,
        require_hmac=require_hmac,
    )

    for bind_key in ("handoff_id", "replay_nonce", "repo_id", "task_id", "finding_id", "workflow_run_id"):
        if req_doc.get(bind_key) != res_doc.get(bind_key):
            raise ValueError(f"Cross-platform handoff binding mismatch on '{bind_key}'.")

    if res_doc["baseline_hashes"] != req_doc["baseline_hashes"]:
        raise ValueError("Baseline hash mismatch between handoff request and result.")

    # Verify target files on disk still match baseline before staging
    for rel, expected_hash in req_doc["baseline_hashes"].items():
        target = safe_target(str(ws), rel)
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected_hash:
            raise ValueError(f"Workspace baseline drifted on {rel}; refusing handoff result.")

    changed_files = list(res_doc.get("changed_files") or [])
    allowed_set = set(req_doc["allowed_files"])
    if not set(changed_files).issubset(allowed_set):
        raise PermissionError("Handoff result attempted modification outside allowed_files.")

    proposed_contents = dict(res_doc.get("proposed_contents") or {})
    for rel in changed_files:
        if _sha256_text(proposed_contents[rel]) != res_doc["proposed_hashes"].get(rel):
            raise ValueError(f"Proposed content checksum mismatch in handoff result for {rel}.")

    if settle_budget:
        record_usage_outcome(
            "tirion",
            task_id=str(res_doc["task_id"]),
            session_id=str(res_doc["session_id"]),
            actual_model_requests=int(res_doc.get("model_steps") or 0),
            outcome=str(res_doc.get("status") or "completed"),
        )

    proposal_doc = None
    if res_doc.get("status") == "implemented" and changed_files:
        proposal_doc = verify_and_create_proposal(
            task=task,
            repo_root=ws,
            session_id=str(res_doc["session_id"]),
            proposed_contents=proposed_contents,
            generation_mode="tirion_isolated",
            remediation_source="tirion_isolated",
            workflow_run_id=str(res_doc["workflow_run_id"]),
            finding_id=str(res_doc["finding_id"]),
            tirion_session_id=str(res_doc.get("tirion_session_id") or ""),
            isolated_checker=isolated_checker,
            proposals_dir=audit_ws / "logs" / "change-proposals",
            index_file=audit_ws / "logs" / "proposals-index.json",
            lock_path=audit_ws / "logs" / "proposals.lock",
        )

    record_structured_event(
        task_id=str(res_doc["task_id"]),
        session_id=str(res_doc["session_id"]),
        workflow_run_id=str(res_doc["workflow_run_id"]),
        repo_id=str(res_doc["repo_id"]),
        event="cross_platform_tirion_handoff_completed",
        agent="developer",
        stage="tirion_worker",
        worker_pid=res_doc.get("worker_pid"),
        execution_mode="live_isolated_windows_handoff",
        started_at=res_doc.get("started_at"),
        completed_at=res_doc.get("completed_at"),
        duration_seconds=res_doc.get("duration_seconds"),
        outcome=str(res_doc.get("status")),
        changed_files=changed_files,
        diff_summary=res_doc.get("diff_summary"),
        human_approval_status=(proposal_doc or {}).get("status", "failed_or_empty"),
        tirion_outcome={
            "status": res_doc.get("status"),
            "execution_mode": "live_isolated_windows_handoff",
            "invoked_live": True,
            "tirion_session_id": res_doc.get("tirion_session_id"),
            "model_steps": res_doc.get("model_steps"),
            "exit_code": res_doc.get("exit_code"),
            "worker_pid": res_doc.get("worker_pid"),
            "diff_available": bool(changed_files),
        },
        log_file=audit_ws / "logs" / "events.jsonl",
    )
    return {
        "handoff_result": res_doc,
        "proposal": proposal_doc,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Execute verified Windows Tirion handoff.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("execute")
    ex.add_argument("--request", type=Path, required=True)
    ex.add_argument("--workspace", type=Path, required=True)
    ex.add_argument("--result", type=Path, required=True)
    ex.add_argument("--auth-key-file", type=Path, default=None)
    ex.add_argument("--require-hmac", action="store_true")
    ex.add_argument("--tirion-home", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.cmd == "execute":
        res = execute_windows_tirion_handoff(
            request_path=args.request,
            workspace=args.workspace,
            result_path=args.result,
            auth_key_file=args.auth_key_file,
            require_hmac=bool(args.require_hmac),
            tirion_home=args.tirion_home,
            require_isolated_tirion_home=True,
        )
        safe_out = {
            k: v
            for k, v in res.items()
            if k not in {"proposed_contents"}
        }
        sys.stdout.write(json.dumps(safe_out, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
