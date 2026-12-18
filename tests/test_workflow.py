from unittest.mock import patch

import pytest

from agents.orchestrator import Task
from agents.workflow import Workflow


@pytest.fixture
def workflow(monkeypatch, tmp_path):
    monkeypatch.setattr("agents.workflow.STOP_FILE", tmp_path / "STOP")
    monkeypatch.setattr("agents.workflow.record_event", lambda *a: None)
    monkeypatch.setattr("agents.audit.record_event", lambda **kw: None)
    return Workflow()


def test_stop_requested(workflow, monkeypatch, tmp_path):
    stop = tmp_path / "STOP"
    stop.touch()
    monkeypatch.setattr("agents.workflow.STOP_FILE", stop)
    task = Task("TEST-1", "Inspect repository")
    assert workflow.execute(task)["status"] == "blocked"


def test_omega_failure(workflow):
    with patch("agents.workflow.run_omega", side_effect=RuntimeError):
        task = Task("TEST-2", "Inspect repository")
        assert workflow.execute(task)["status"] == "failed"


@pytest.mark.parametrize(
    ("gate", "expected"),
    [("passed", "completed"), ("blocked", "blocked")],
)
def test_quality_gate(workflow, gate, expected):
    with (
        patch("agents.workflow.Tester.run_checks", return_value={"status": "passed"}),
        patch("agents.workflow.SonarAdapter.analyze", return_value={"status": gate}),
    ):
        task = Task("TEST-3", "Verify repository")
        assert workflow.verify(task, {})["status"] == expected


def test_cli(workflow):
    from run_workflow import main

    with patch.object(Workflow, "execute", return_value={"status": "completed"}):
        assert main() == 0
