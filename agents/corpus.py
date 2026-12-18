"""Persist validated regression cases without executing AI code."""

import json
import os

from agents.regression import expected_policy, run_cases
from agents.workflow import ROOT
from integrations.control import checkpoint

CORPUS = ROOT / "logs" / "regression-corpus.json"
MAX_CASES = 200


def load_cases():
    if not CORPUS.exists():
        return []

    cases = json.loads(CORPUS.read_text())

    if not isinstance(cases, list) or len(cases) > MAX_CASES:
        raise ValueError("Invalid regression corpus.")

    for case in cases:
        if not isinstance(case, dict) or set(case) != {"path", "expected"}:
            raise ValueError("Invalid stored case.")

        path = case["path"]
        if not isinstance(path, str) or not 1 <= len(path) <= 200:
            raise ValueError("Invalid stored path.")

        if any(ord(char) < 32 for char in path):
            raise ValueError("Invalid path characters.")

        if case["expected"] != expected_policy(path):
            raise ValueError("Stored case violates policy.")

    return cases


def retain_cases(results):
    checkpoint()
    cases = load_cases()
    added = 0

    for result in results:
        if not result["passed"]:
            continue

        case = {
            "path": result["path"],
            "expected": result["expected"],
        }

        if case not in cases and len(cases) < MAX_CASES:
            cases.append(case)
            added += 1

    if added:
        CORPUS.parent.mkdir(parents=True, exist_ok=True)
        temporary = CORPUS.with_suffix(".tmp")

        with temporary.open("w") as handle:
            json.dump(cases, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())

        temporary.replace(CORPUS)

    return {"added": added, "total": len(cases)}


def replay_corpus():
    cases = load_cases()
    results = []

    for index in range(0, len(cases), 20):
        checkpoint()
        results.extend(run_cases(cases[index : index + 20]))

    return {
        "executed": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": sum(not item["passed"] for item in results),
    }
