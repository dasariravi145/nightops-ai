"""Verify operator cancellation and execution deadlines."""

import sys
import time

import pytest

from integrations import control
from integrations.process import run_process


def test_operator_stop(tmp_path, monkeypatch):
    stop = tmp_path / "STOP"
    stop.touch()
    monkeypatch.setattr(control, "STOP_FILE", stop)

    with pytest.raises(control.ExecutionStopped):
        control.checkpoint()


def test_expired_deadline(monkeypatch):
    monkeypatch.setattr(control, "SESSION_DEADLINE", 0)

    with pytest.raises(control.ExecutionStopped):
        control.checkpoint()


def test_successful_process():
    result = run_process([sys.executable, "-c", "print('OK')"])

    assert result.returncode == 0
    assert result.stdout.strip() == "OK"


def test_active_cancellation(monkeypatch):
    monkeypatch.setattr(
        control,
        "SESSION_DEADLINE",
        time.monotonic() + 0.5,
    )

    with pytest.raises(control.ExecutionStopped):
        run_process([sys.executable, "-c", "import time; time.sleep(30)"])


def test_output_capture_required():
    with pytest.raises(ValueError):
        run_process([], capture_output=False)
