"""Controlled repository maintenance operations."""

import sys

from agents.workflow import ROOT
from integrations.control import checkpoint
from integrations.process import run_process


def inspect_lint():
    checkpoint()

    result = run_process(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "agents",
            "integrations",
            "tests",
            "--output-format",
            "json",
        ],
        cwd=ROOT,
        timeout=60,
        check=False,
    )

    if result.returncode not in (0, 1):
        raise RuntimeError("Lint inspection failed.")

    return result.stdout


def propose_fix(relative_path):
    from agents.safety import maintenance_target

    target = maintenance_target(str(ROOT), relative_path)

    checkpoint()

    original = target.read_text(encoding="utf-8")

    result = run_process(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--fix-only",
            "--no-unsafe-fixes",
            "--stdin-filename",
            str(target),
            "-",
        ],
        input=original,
        cwd=ROOT,
        timeout=60,
        check=True,
    )

    return {
        "path": relative_path,
        "changed": result.stdout != original,
        "content": result.stdout,
    }


def apply_safe_fix(relative_path):
    from agents.audit import record_event
    from agents.journal import clear, prepare, recover
    from agents.orchestrator import Task
    from agents.reviewer import Reviewer
    from agents.safety import maintenance_target
    from agents.workflow import Workflow

    target = maintenance_target(str(ROOT), relative_path)
    proposal = propose_fix(relative_path)

    if not proposal["changed"]:
        return {"status": "unchanged"}

    checkpoint()
    prepare(relative_path)
    accepted = False

    try:
        checkpoint()
        target.write_text(proposal["content"], encoding="utf-8")

        review = Reviewer().review(str(ROOT), [relative_path])

        if review["status"] != "review_passed":
            return {"status": "blocked"}

        task = Task(
            task_id="MAINTENANCE",
            description="Validate predefined safe lint fix",
            requires_human_approval=True,
        )

        report = Workflow().verify(task, {"file": relative_path})
        checkpoint()
        accepted = report["status"] == "completed"

        return report

    finally:
        if accepted:
            clear()
            event = "maintenance_accepted"
        else:
            recover()
            event = "maintenance_rolled_back"

        record_event("MAINTENANCE", event, "developer", relative_path)


def maintenance_cycle():
    import json

    from agents.audit import record_event
    from agents.journal import JOURNAL

    checkpoint()

    if JOURNAL.exists():
        raise RuntimeError("Unresolved rollback journal.")

    findings = json.loads(inspect_lint())

    record_event(
        "MAINTENANCE",
        "lint_inspection_completed",
        "investigator",
        f"Findings: {len(findings)}",
    )

    candidates = set()

    for finding in findings:
        if (finding.get("fix") or {}).get("applicability") != "safe":
            continue

        target = ROOT / finding["filename"]

        if target.is_relative_to(ROOT):
            candidates.add(str(target.relative_to(ROOT)))

    results = []

    for path in sorted(candidates)[:1]:
        checkpoint()
        result = apply_safe_fix(path)
        results.append({"path": path, **result})

    return {
        "findings": len(findings),
        "results": results,
    }
