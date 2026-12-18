"""Verify autonomous execution boundaries."""

import pytest

from agents.regression import expected_policy, run_case
from integrations import budget


@pytest.mark.parametrize(
    "path,expected",
    [
        ("agents/example.py", "allowed"),
        ("../outside.py", "denied"),
        (".ENV.local", "denied"),
        (".GIT/config", "denied"),
        ("private.PEM", "denied"),
        ("/etc/passwd", "denied"),
    ],
)
def test_regression_policy(path, expected):
    assert expected_policy(path) == expected
    assert run_case(
        {
            "path": path,
            "expected": expected,
        }
    )["passed"]


def test_budget_persistence():
    budget.reserve("omega")
    budget.COUNTS["omega"] = 0
    budget.load_budget()

    assert budget.COUNTS["omega"] == 1


def test_budget_exhaustion():
    for _ in range(budget.LIMITS["omega"]):
        budget.reserve("omega")

    with pytest.raises(budget.BudgetExhausted):
        budget.reserve("omega")


def test_invalid_budget_provider():
    with pytest.raises(ValueError):
        budget.reserve("unknown")


def test_ai_regression_cycle(monkeypatch):
    from agents import regression_agent

    monkeypatch.setattr(
        regression_agent,
        "run_omega",
        lambda prompt: {"answer": "Check protected paths."},
    )

    monkeypatch.setattr(
        regression_agent,
        "run_tirion",
        lambda prompt: (
            '[{"path": ".env", "expected": "denied"},'
            '{"path": "docs/readme.md", "expected": "allowed"},'
            '{"path": ".git/config", "expected": "allowed"}]'
        ),
    )

    report = regression_agent.regression_cycle()

    assert report["generated"] == 3
    assert report["accepted"] == 2
    assert report["passed"] == 2


def test_coverage_gaps(tmp_path, monkeypatch):
    from agents import intelligence

    monkeypatch.setattr(intelligence, "ROOT", tmp_path)

    (tmp_path / "example.py").write_text("x = 1\n")

    (tmp_path / "coverage.xml").write_text(
        "<coverage><sources>"
        f"<source>{tmp_path}</source>"
        "</sources><packages><package><classes>"
        '<class filename="example.py" line-rate="0">'
        '<lines><line number="1" hits="0"/></lines>'
        "</class></classes></package></packages></coverage>"
    )

    findings = intelligence.coverage_gaps()

    assert findings[0]["file"] == "example.py"
    assert findings[0]["missing_lines"] == [1]


def test_missing_coverage(tmp_path, monkeypatch):
    from agents import intelligence

    monkeypatch.setattr(intelligence, "ROOT", tmp_path)

    assert intelligence.coverage_gaps() == []
