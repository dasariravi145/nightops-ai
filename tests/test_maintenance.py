"""Verify restricted maintenance and rollback."""

from unittest.mock import Mock

import pytest

from agents import journal, maintenance, workflow
from agents.safety import maintenance_target


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    folder = tmp_path / "agents"
    folder.mkdir()
    target = folder / "example.py"
    target.write_text("import os\n\nx = 1\n")

    monkeypatch.setattr(maintenance, "ROOT", tmp_path)
    monkeypatch.setattr(journal, "ROOT", tmp_path)
    monkeypatch.setattr(journal, "JOURNAL", tmp_path / "rollback.json")

    return tmp_path, target


def test_restricted_path(workspace):
    root, target = workspace

    assert maintenance_target(str(root), "agents/example.py") == target

    with pytest.raises(PermissionError):
        maintenance_target(str(root), "../outside.py")


def test_safe_fix_proposal(workspace):
    _, target = workspace
    original = target.read_text()

    proposal = maintenance.propose_fix("agents/example.py")

    assert proposal["changed"]
    assert "import os" not in proposal["content"]
    assert target.read_text() == original


@pytest.mark.parametrize("status", ["completed", "blocked"])
def test_transaction(workspace, monkeypatch, status):
    _, target = workspace
    original = target.read_text()

    monkeypatch.setattr(
        workflow.Workflow,
        "verify",
        Mock(return_value={"status": status}),
    )

    result = maintenance.apply_safe_fix("agents/example.py")

    assert result["status"] == status
    assert not journal.JOURNAL.exists()

    if status == "completed":
        assert "import os" not in target.read_text()
    else:
        assert target.read_text() == original


def test_python_recovery(workspace):
    _, target = workspace
    original = target.read_text()

    journal.prepare("agents/example.py")
    target.write_text("x = 2\n")

    assert journal.recover()
    assert target.read_text() == original
    assert not journal.JOURNAL.exists()
