from unittest.mock import Mock, patch

import pytest

from integrations.omega import run_omega


def test_omega_restrictions(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "dummy-token")

    with patch("integrations.omega.subprocess.run") as run:
        run.return_value = Mock(stdout="NIGHTOPS_OK")
        assert run_omega("Test") == {
            "status": "ok",
            "answer": "NIGHTOPS_OK",
        }

        command = run.call_args.args[0]
        assert command[:2] == ["omega", "run"]
        assert "--spec" in command
        assert "--no-mcp" in command
        assert "--no-learned-skills" in command
        assert "--no-route-policy" in command
        assert "--no-context-repair-policy" in command
        assert "SONAR_TOKEN" not in run.call_args.kwargs["env"]
        assert run.call_args.kwargs["timeout"] == 120
        assert run.call_args.kwargs["check"] is True


def test_omega_empty_response():
    with patch("integrations.omega.subprocess.run") as run:
        run.return_value = Mock(stdout="")
        with pytest.raises(RuntimeError, match="empty response"):
            run_omega("Test")
