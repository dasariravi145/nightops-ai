from unittest.mock import Mock, patch

from integrations.tirion import run_tirion


def test_tirion_restrictions(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "dummy-token")

    with patch("integrations.tirion.subprocess.check_output", return_value="workspace"), \
         patch("integrations.tirion.subprocess.run") as run:
        run.return_value = Mock(stdout="Test plan")
        assert run_tirion("Test") == "Test plan"

        command = run.call_args.args[0]
        assert "--shell-sandbox" in command
        assert "required" in command
        assert "fail-on-ask" in command
        assert "--no-subagents" in command
        assert command[command.index("--deny-tool") + 1] == "*"
        assert "SONAR_TOKEN" not in run.call_args.kwargs["env"]
