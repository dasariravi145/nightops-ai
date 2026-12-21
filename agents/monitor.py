"""Execute real engineering health checks."""

import json
import os
import time

from agents.audit import record_event
from agents.corpus import replay_corpus
from agents.evidence import collect_evidence
from agents.filesystem_checks import filesystem_cycle
from agents.intelligence import coverage_gaps, engineering_backlog
from agents.telemetry import (
    collect_host_resources,
    probe_sonarqube_telemetry,
    read_coverage_summary,
    record_telemetry_observation,
)
from agents.tester import Tester
from agents.workflow import ROOT
from integrations.control import checkpoint
from integrations.sonar import SonarError


def monitor_cycle(*, session_id: str | None = None, mode: str | None = None):
    checkpoint()
    started = time.monotonic()

    checks = Tester().run_checks(str(ROOT))

    checkpoint()
    evidence = json.loads(collect_evidence(str(ROOT)))
    try:
        backlog = engineering_backlog()
    except (SonarError, RuntimeError, OSError, ValueError) as exc:
        backlog = {
            "coverage_gaps": coverage_gaps(),
            "sonar": {
                "available": False,
                "status": "unavailable",
                "error": type(exc).__name__,
            },
        }
    corpus_res = replay_corpus()
    fs_res = filesystem_cycle()
    cov_summary = (checks.get("summary") or {}).get("coverage") or read_coverage_summary(ROOT)
    tests_summary = (checks.get("summary") or {}).get("tests") or {
        "status": checks["status"],
        "available": False,
    }
    ruff_summary = (checks.get("summary") or {}).get("ruff") or {"status": checks["status"]}

    elapsed = round(time.monotonic() - started, 2)
    report = {
        "checks": checks["status"],
        "tests": tests_summary,
        "ruff": ruff_summary,
        "coverage": {
            "available": cov_summary.get("available"),
            "line_coverage": cov_summary.get("line_coverage"),
            "lines_covered": cov_summary.get("lines_covered"),
            "lines_valid": cov_summary.get("lines_valid"),
        },
        "filesystem_checks": fs_res,
        "regression_corpus": corpus_res,
        "evidence": evidence,
        "coverage_gaps_count": (
            cov_summary.get("files_with_gaps_count")
            if isinstance(cov_summary.get("files_with_gaps_count"), int)
            else len(backlog.get("coverage_gaps") or [])
        ),
        "elapsed_seconds": elapsed,
    }

    # Keep audit event compact so security truncation limits never cut core verdicts.
    compact_event = {
        "checks": checks["status"],
        "tests": {
            "status": tests_summary.get("status", checks["status"]),
            "passed": tests_summary.get("passed"),
            "failed": tests_summary.get("failed"),
            "skipped": tests_summary.get("skipped"),
            "total": tests_summary.get("total"),
        },
        "ruff": {"status": ruff_summary.get("status"), "findings": ruff_summary.get("findings")},
        "coverage_percent": cov_summary.get("line_coverage"),
        "filesystem_ok": all(fs_res.values()) if fs_res else False,
        "regression_failed": corpus_res.get("failed", 0),
        "coverage_gaps_count": report["coverage_gaps_count"],
        "elapsed_seconds": elapsed,
    }

    record_event(
        "MONITOR",
        "engineering_health_checked",
        "tester",
        json.dumps(compact_event, sort_keys=True),
    )

    resolved_mode = mode or (
        "offline_deterministic" if os.environ.get("NIGHTSHIFT_OFFLINE_ONLY") == "1" else "local"
    )
    sonar_probe = probe_sonarqube_telemetry(ROOT)
    record_telemetry_observation(
        ROOT,
        session_id=session_id,
        mode=resolved_mode,
        tests_summary=tests_summary,
        ruff_summary=ruff_summary,
        coverage_summary=cov_summary,
        filesystem_checks=fs_res,
        regression_corpus=corpus_res,
        sonar_probe=sonar_probe,
        host_resources=collect_host_resources(ROOT),
    )

    if report["checks"] != "passed":
        raise RuntimeError("Engineering verification failed.")

    if report["regression_corpus"]["failed"]:
        raise RuntimeError("Stored regression failed.")

    if not all(report["filesystem_checks"].values()):
        raise RuntimeError("Filesystem security regression failed.")

    return {**report, "backlog": backlog}
