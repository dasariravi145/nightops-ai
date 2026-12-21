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
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "ai-budget-ledger.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})


@pytest.fixture(autouse=True)
def isolate_regression_corpus(tmp_path, monkeypatch):
    from agents import corpus

    monkeypatch.setattr(corpus, "CORPUS", tmp_path / "regression-corpus.json")


@pytest.fixture(autouse=True)
def isolate_offline_flag(monkeypatch):
    monkeypatch.delenv("NIGHTSHIFT_OFFLINE_ONLY", raising=False)


@pytest.fixture(autouse=True)
def isolate_session_ledger(tmp_path, monkeypatch):
    from agents import discovery, proposals, repo_onboarding, session_accounting

    monkeypatch.setattr(session_accounting, "SESSIONS_FILE", tmp_path / "sessions.json")
    monkeypatch.setattr(session_accounting, "SESSIONS_LOCK", tmp_path / "sessions.lock")
    monkeypatch.setattr(repo_onboarding, "REPOSITORIES_FILE", tmp_path / "repositories.json")
    monkeypatch.setattr(repo_onboarding, "REPOSITORIES_LOCK", tmp_path / "repositories.lock")
    monkeypatch.setattr(discovery, "DISCOVERY_FINDINGS_FILE", tmp_path / "findings.json")
    monkeypatch.setattr(discovery, "BACKLOG_FILE", tmp_path / "backlog.json")
    monkeypatch.setattr(discovery, "BACKLOG_LOCK", tmp_path / "backlog.lock")
    monkeypatch.setattr(proposals, "PROPOSALS_DIR", tmp_path / "change-proposals")
    monkeypatch.setattr(proposals, "PROPOSALS_INDEX_FILE", tmp_path / "proposals-index.json")
    monkeypatch.setattr(proposals, "PROPOSALS_LOCK", tmp_path / "proposals.lock")
