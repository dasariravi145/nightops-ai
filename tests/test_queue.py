"""Verify queue execution and persistent task handling."""

import json
from unittest.mock import Mock

import pytest

import run_queue
from agents import manifest, state


@pytest.fixture
def queue_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(run_queue, "ROOT", tmp_path)
    monkeypatch.setattr(manifest, "ROOT", tmp_path)
    monkeypatch.setattr(run_queue, "STOP_FILE", tmp_path / "STOP")
    monkeypatch.setattr(run_queue, "JOURNAL", tmp_path / "rollback.json")
    monkeypatch.setattr(run_queue, "recover", Mock(return_value=False))
    monkeypatch.setattr(state, "STATE_FILE", tmp_path / "state.json")

    (tmp_path / "tasks").mkdir()
    (tmp_path / "sandbox").mkdir()

    queue = [
        {
            "id": f"DOC-00{i}",
            "description": "Prepare documentation",
            "path": f"sandbox/doc{i}.md",
            "approved": i != 3,
        }
        for i in range(1, 4)
    ]

    (tmp_path / "tasks/queue.json").write_text(json.dumps(queue))
    return tmp_path


def test_queue_completion(queue_workspace, monkeypatch):
    execute = Mock(return_value={"status": "completed"})
    monkeypatch.setattr(run_queue, "execute_task", execute)

    run_queue.run_tasks()
    run_queue.run_tasks()

    assert execute.call_count == 2
    assert state.load_state() == {
        "DOC-001": "completed",
        "DOC-002": "completed",
    }


def test_queue_failure(queue_workspace, monkeypatch):
    execute = Mock(
        side_effect=[
            RuntimeError("Task failed"),
            {"status": "completed"},
        ]
    )
    monkeypatch.setattr(run_queue, "execute_task", execute)

    run_queue.run_tasks()

    assert state.load_state() == {
        "DOC-001": "failed",
        "DOC-002": "completed",
    }


def test_queue_stop(queue_workspace, monkeypatch):
    (queue_workspace / "STOP").touch()
    execute = Mock()
    monkeypatch.setattr(run_queue, "execute_task", execute)

    run_queue.run_tasks()

    execute.assert_not_called()


def test_unresolved_journal(queue_workspace, monkeypatch):
    (queue_workspace / "rollback.json").touch()
    execute = Mock()
    monkeypatch.setattr(run_queue, "execute_task", execute)

    run_queue.run_tasks()

    execute.assert_not_called()
