"""Meaningful deterministic unattended engineering workload checks for NIGHTOPS AI."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.audit import AUDIT_REDACT_PATTERNS, record_event
from agents.telemetry import read_coverage_summary, update_scheduler_telemetry_state
from agents.tx_journal import TransactionCorruptionError, TransactionJournal
from agents.workflow_state import WorkflowStateCorruptionError, verify_omega_checkpoint_file
from integrations.control import checkpoint

_SCAN_SUFFIXES = frozenset({".py", ".js", ".mjs", ".json", ".yml", ".yaml", ".properties"})
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".scannerwork",
        "logs",
        "tests",
    }
)


def _check_repo_manifests(ws: Path) -> dict[str, Any]:
    required_files = (
        "README.md",
        "LICENSE",
        ".gitignore",
        "pyproject.toml",
        "sonar-project.properties",
        ".github/workflows/sonarcloud.yml",
        "omega_runtime/package.json",
    )
    missing = [rel for rel in required_files if not (ws / rel).is_file()]
    omega_pins_ok = False
    pkg_file = ws / "omega_runtime" / "package.json"
    if pkg_file.is_file():
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8"))
            deps = pkg.get("dependencies") or {}
            omega_pins_ok = all(
                str(deps.get(name) or "") == "1.7.0"
                for name in ("@future-agi/omega-core", "@future-agi/omega-sdk", "@future-agi/omega-memory")
            )
        except (OSError, json.JSONDecodeError):
            omega_pins_ok = False

    status = "passed" if not missing and omega_pins_ok else "warning"
    return {
        "id": "WK-MANIFEST",
        "category": "config_integrity",
        "severity": "info" if status == "passed" else "warning",
        "title": "Repository manifests and Omega SDK dependency pins",
        "status": status,
        "details": (
            f"All {len(required_files)} governance/CI files verified; Omega 1.7.0 pinned={omega_pins_ok}."
            if not missing
            else f"Missing manifest files: {', '.join(missing)}"
        ),
        "checked_at": datetime.now(UTC).isoformat(),
    }


def _check_secret_hygiene(ws: Path) -> dict[str, Any]:
    scanned = 0
    flagged_files: list[str] = []
    for path in sorted(ws.rglob("*")):
        checkpoint()
        if scanned >= 200:
            break
        if not path.is_file():
            continue
        rel = path.relative_to(ws)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix.lower() not in _SCAN_SUFFIXES or path.stat().st_size > 256 * 1024:
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        # Only count genuine secret signatures; ignore test fixtures & audit regex definitions.
        if rel.as_posix() == "agents/audit.py":
            continue
        for pat in AUDIT_REDACT_PATTERNS[-2:]:
            if re.search(pat, text):
                flagged_files.append(rel.as_posix())
                break

    return {
        "id": "WK-SECRET-HYGIENE",
        "category": "security_hygiene",
        "severity": "critical" if flagged_files else "info",
        "title": "Source secret-pattern hygiene inspection",
        "status": "failed" if flagged_files else "passed",
        "details": (
            f"Scanned {scanned} workspace source/config files; 0 exposed key patterns detected."
            if not flagged_files
            else f"Potential secret pattern matches in {len(flagged_files)} file(s): {', '.join(flagged_files[:5])}"
        ),
        "checked_at": datetime.now(UTC).isoformat(),
    }


def _check_checkpoints_and_journal(ws: Path) -> dict[str, Any]:
    cp_dir = ws / "logs" / "omega-checkpoints"
    verified = 0
    corrupt = 0
    if cp_dir.is_dir():
        for cp in sorted(cp_dir.glob("*.checkpoint.json"))[:20]:
            checkpoint()
            try:
                verify_omega_checkpoint_file(cp)
                verified += 1
            except (WorkflowStateCorruptionError, OSError, ValueError):
                corrupt += 1

    tx_unresolved = False
    tx_corrupt = False
    try:
        tx_unresolved = TransactionJournal(ws).has_unresolved()
    except (TransactionCorruptionError, OSError, ValueError):
        tx_corrupt = True

    ok = corrupt == 0 and not tx_corrupt and not tx_unresolved
    return {
        "id": "WK-CHECKPOINT-INTEGRITY",
        "category": "recovery_readiness",
        "severity": "critical" if (corrupt or tx_corrupt) else ("warning" if tx_unresolved else "info"),
        "title": "Omega checkpoint SHA-256 and transaction journal integrity",
        "status": "passed" if ok else "warning",
        "details": (
            f"Verified {verified} checkpoint(s), corrupt={corrupt}, tx_unresolved={tx_unresolved}."
        ),
        "checked_at": datetime.now(UTC).isoformat(),
    }


def _check_documentation_sync(ws: Path) -> dict[str, Any]:
    readme = ws / "README.md"
    if not readme.is_file():
        return {
            "id": "WK-DOCS",
            "category": "documentation",
            "severity": "warning",
            "title": "Documentation consistency check",
            "status": "warning",
            "details": "README.md missing from workspace.",
            "checked_at": datetime.now(UTC).isoformat(),
        }
    text = readme.read_text(encoding="utf-8", errors="ignore")
    expected_refs = ("run_scheduler.py", "run_dashboard.py", "run_queue.py")
    missing_refs = [name for name in expected_refs if not (ws / name).is_file()]
    undocumented = [name for name in expected_refs if name not in text]
    return {
        "id": "WK-DOCS",
        "category": "documentation",
        "severity": "info" if not missing_refs else "warning",
        "title": "README entrypoint and runtime alignment",
        "status": "passed" if not missing_refs else "warning",
        "details": (
            f"Entrypoints verified; not mentioned in README={len(undocumented)}."
            if not missing_refs
            else f"Missing entrypoints: {', '.join(missing_refs)}"
        ),
        "checked_at": datetime.now(UTC).isoformat(),
    }


def _check_coverage_backlog(ws: Path) -> dict[str, Any]:
    cov = read_coverage_summary(ws, max_files=10)
    if not cov.get("available"):
        return {
            "id": "WK-COVERAGE",
            "category": "coverage_prioritization",
            "severity": "info",
            "title": "Test coverage gap prioritization",
            "status": "unavailable",
            "details": "No coverage.xml report present yet.",
            "checked_at": datetime.now(UTC).isoformat(),
        }
    top_files = cov.get("files") or []
    top_summary = ", ".join(
        f"{item['file']} ({item['coverage']}%, -{item['lines_missed']}L)"
        for item in top_files[:3]
    )
    return {
        "id": "WK-COVERAGE",
        "category": "coverage_prioritization",
        "severity": "info",
        "title": f"Overall coverage {cov['line_coverage']}% across {cov['lines_valid']} lines",
        "status": "passed" if (cov["line_coverage"] or 0) >= 80 else "warning",
        "details": (
            f"Top gaps: {top_summary}" if top_summary else "All tracked files at 100% coverage."
        ),
        "checked_at": datetime.now(UTC).isoformat(),
    }


def run_deterministic_workload(workspace: Path) -> list[dict[str, Any]]:
    """Run bounded deterministic repository engineering checks and persist findings."""
    ws = workspace.resolve()
    checkpoint()
    findings = [
        _check_repo_manifests(ws),
        _check_secret_hygiene(ws),
        _check_checkpoints_and_journal(ws),
        _check_documentation_sync(ws),
        _check_coverage_backlog(ws),
    ]
    update_scheduler_telemetry_state(ws, workload_findings=findings)
    passed = sum(1 for item in findings if item["status"] == "passed")
    record_event(
        "WORKLOAD",
        "deterministic_workload_completed",
        "investigator",
        f"checks={len(findings)} passed={passed}",
    )
    return findings
