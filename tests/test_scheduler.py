"""Verify scheduler safety without live API calls."""

import subprocess
from unittest.mock import Mock

import pytest

import run_scheduler
from integrations import recovery


def test_scheduler_stop(tmp_path, monkeypatch):
    stop = tmp_path / "STOP"
    stop.touch()

    runner = Mock()
    monkeypatch.setattr(run_scheduler, "STOP_FILE", stop)
    monkeypatch.setattr(run_scheduler, "run_queue", runner)
    monkeypatch.setattr(run_scheduler, "record_event", Mock())

    (tmp_path / "logs").mkdir(exist_ok=True)
    run_scheduler.run_session(workspace=tmp_path)

    runner.assert_not_called()


def test_transient_retry(monkeypatch):
    sleep = Mock()
    monkeypatch.setattr(recovery, "interruptible_wait", sleep)

    operation = Mock(
        side_effect=[
            subprocess.CalledProcessError(1, "agent", stderr="503"),
            "success",
        ]
    )

    assert recovery.run_with_retry(operation) == "success"
    assert operation.call_count == 2
    sleep.assert_called_once_with(30)


def test_permission_failure(monkeypatch):
    sleep = Mock()
    monkeypatch.setattr(recovery, "interruptible_wait", sleep)

    operation = Mock(
        side_effect=subprocess.CalledProcessError(1, "agent", stderr="Permission denied")
    )

    with pytest.raises(subprocess.CalledProcessError):
        recovery.run_with_retry(operation)

    assert operation.call_count == 1
    sleep.assert_not_called()


def test_quota_failure_no_retry(monkeypatch):
    sleep = Mock()
    monkeypatch.setattr(recovery, "interruptible_wait", sleep)

    operation = Mock(
        side_effect=subprocess.CalledProcessError(1, "agent", output="RESOURCE_EXHAUSTED")
    )

    with pytest.raises(subprocess.CalledProcessError):
        recovery.run_with_retry(operation)

    assert operation.call_count == 1
    sleep.assert_not_called()


def test_stdout_transient_retry(monkeypatch):
    sleep = Mock()
    monkeypatch.setattr(recovery, "interruptible_wait", sleep)

    operation = Mock(
        side_effect=[
            subprocess.CalledProcessError(1, "agent", output="503 service unavailable"),
            "success",
        ]
    )

    assert recovery.run_with_retry(operation) == "success"
    sleep.assert_called_once_with(30)
