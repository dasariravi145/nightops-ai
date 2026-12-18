from unittest.mock import Mock, patch

from integrations.omega import run_omega


def test_omega_restrictions(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "dummy-token")

    with patch("integrations.omega.subprocess.run") as run:
        run.return_value = Mock(stdout='{"status":"ok"}')
        assert run_omega("Test") == {"status": "ok"}

        command = run.call_args.args[0]
        assert "--preaction-deny" in command
        assert "--no-learning" in command
        assert "--solo" in command
        assert "SONAR_TOKEN" not in run.call_args.kwargs["env"]
