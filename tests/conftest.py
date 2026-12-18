"""Keep test audit events separate from real execution evidence."""

import pytest

from agents import audit


@pytest.fixture(autouse=True)
def isolate_audit_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "events.jsonl")
