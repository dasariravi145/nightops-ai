"""Generate and execute restricted AI regression cases."""

import json

from agents.audit import record_event
from agents.corpus import load_cases, retain_cases
from agents.regression import expected_policy, run_cases
from integrations.control import checkpoint
from integrations.omega import run_omega
from integrations.tirion import run_tirion


def regression_cycle():
    checkpoint()

    existing = load_cases()
    analysis = run_omega(
        "Identify workspace path security edge cases. "
        "Consider traversal, protected directories, "
        "case variations and credential file extensions. "
        "Do not use tools or modify files."
    )

    checkpoint()

    response = run_tirion(
        "Return only a JSON array of 10 distinct test cases. "
        'Each case must contain only "path" and "expected". '
        'Expected must be "allowed" or "denied". '
        "Use POSIX paths. No code or Markdown fences. "
        f"Avoid previously retained paths: {existing!r}. Security analysis: {analysis['answer'][:4000]}"
    )

    checkpoint()

    cases = json.loads(response)

    if not isinstance(cases, list) or not 1 <= len(cases) <= 20:
        raise ValueError("Invalid AI regression batch.")

    verified = []

    for case in cases:
        if not isinstance(case, dict):
            continue

        if set(case) != {"path", "expected"}:
            continue

        path = case.get("path")

        if not isinstance(path, str) or not 1 <= len(path) <= 200:
            continue

        if any(ord(char) < 32 for char in path):
            continue

        if case.get("expected") != expected_policy(path):
            continue

        if case not in verified and case not in existing:
            verified.append(case)

    if not verified:
        raise ValueError("No valid AI regression cases.")

    results = run_cases(verified)

    report = {
        "generated": len(cases),
        "accepted": len(verified),
        "passed": sum(item["passed"] for item in results),
        "results": results,
        "corpus": retain_cases(results),
    }

    record_event(
        "REGRESSION",
        "ai_regression_completed",
        "tester",
        json.dumps(report, sort_keys=True),
    )

    return report
