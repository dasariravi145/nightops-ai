"""Test agent execution without external API calls."""

import subprocess
from unittest.mock import Mock

import pytest

from agents import executor, tester


@pytest.fixture
def item():
    return {
        "id": "DOC-001",
        "description": "Prepare documentation",
        "path": "sandbox/test.md",
        "approved": True,
    }


def test_unapproved_executor(item):
    item["approved"] = False
    assert executor.execute_task(item)["status"] == "awaiting_approval"


@pytest.mark.parametrize("content", ["Document", ""])
def test_executor(item, monkeypatch, content):
    monkeypatch.setattr(executor, "Workflow", Mock())
    monkeypatch.setattr(executor, "collect_evidence", Mock(return_value="{}"))
    monkeypatch.setattr(executor, "run_omega", Mock(return_value={"answer": "Analysis"}))
    monkeypatch.setattr(executor, "run_tirion", Mock(return_value=content))
    writer = Mock(return_value={"status": "completed"})
    monkeypatch.setattr(executor, "implement", writer)

    if content:
        assert executor.execute_task(item)["status"] == "completed"
        writer.assert_called_once()
    else:
        with pytest.raises(RuntimeError):
            executor.execute_task(item)
        writer.assert_not_called()


@pytest.mark.parametrize("exit_code", [0, 1])
def test_quality_checks(tmp_path, monkeypatch, exit_code):
    result = subprocess.CompletedProcess([], exit_code, stdout="Output", stderr="")
    monkeypatch.setattr(tester, "run_process", Mock(return_value=result))
    report = tester.Tester().run_checks(str(tmp_path))
    expected = "passed" if exit_code == 0 else "failed"
    assert report["status"] == expected


def test_check_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(
        tester, "run_process", Mock(side_effect=subprocess.TimeoutExpired("test", 120))
    )
    report = tester.Tester().run_checks(str(tmp_path))
    assert report["status"] == "failed"
