"""Keep test audit events separate from real execution evidence."""

import pytest

from agents import audit


@pytest.fixture(autouse=True)
def isolate_audit_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "events.jsonl")


@pytest.fixture(autouse=True)
def isolate_ai_budget(tmp_path, monkeypatch):
    from integrations import budget

    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "ai-budget.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})


@pytest.fixture(autouse=True)
def isolate_regression_corpus(tmp_path, monkeypatch):
    from agents import corpus

    monkeypatch.setattr(corpus, "CORPUS", tmp_path / "regression-corpus.json")
