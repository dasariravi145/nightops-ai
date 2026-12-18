"""Verify approved implementation and rollback."""

import pytest

from agents import implementation, journal
from agents.orchestrator import Task
from agents.workflow import Workflow


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(implementation, "ROOT", tmp_path)
    monkeypatch.setattr(journal, "ROOT", tmp_path)
    monkeypatch.setattr(journal, "JOURNAL", tmp_path / "rollback.json")
    monkeypatch.setattr(Workflow, "checkpoint", lambda self: None)
    (tmp_path / "sandbox").mkdir()
    return tmp_path


def make_task():
    return Task("DOC-001", "Prepare documentation", requires_human_approval=True)


def test_approval_required(workspace):
    result = implementation.implement(make_task(), str(workspace), "sandbox/test.md", "Content")
    assert result["status"] == "awaiting_approval"
    assert not (workspace / "sandbox/test.md").exists()


@pytest.mark.parametrize("status", ["completed", "blocked"])
def test_implementation_result(workspace, monkeypatch, status):
    target = workspace / "sandbox/test.md"
    target.write_text("Original")

    monkeypatch.setattr(Workflow, "verify", lambda self, task, report: {"status": status})

    result = implementation.implement(
        make_task(), str(workspace), "sandbox/test.md", "Updated", approved=True
    )

    assert result["status"] == status
    expected = "Updated" if status == "completed" else "Original"
    assert target.read_text() == expected
    assert not journal.JOURNAL.exists()


def test_review_rollback(workspace):
    result = implementation.implement(
        make_task(), str(workspace), "sandbox/test.md", 'password = "dummy"', approved=True
    )

    assert result["status"] == "blocked"
    assert not (workspace / "sandbox/test.md").exists()
    assert not journal.JOURNAL.exists()


@pytest.mark.parametrize("path", ["test.md", "sandbox/test.py"])
def test_restricted_target(workspace, path):
    with pytest.raises(PermissionError):
        implementation.implement(make_task(), str(workspace), path, "Content", approved=True)
