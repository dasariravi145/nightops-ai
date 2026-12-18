from unittest.mock import Mock, patch

import pytest

from integrations.sonar import SonarAdapter


@pytest.mark.parametrize("code,output,expected", [
    (0, "QUALITY GATE STATUS: PASSED", "passed"),
    (1, "QUALITY GATE STATUS: FAILED", "blocked"),
    (0, "Unknown result", "blocked"),
])
def test_quality_gate(code, output, expected):
    with patch("integrations.sonar.subprocess.run") as run:
        run.return_value = Mock(returncode=code, stdout=output)
        result = SonarAdapter().analyze("dummy-token")
        assert result["status"] == expected
        assert result["exit_code"] == code


def test_empty_token():
    with pytest.raises(RuntimeError):
        SonarAdapter().analyze("")


def test_server_version():
    with patch("integrations.sonar.requests.get") as get:
        get.return_value.json.return_value = {
            "status": "UP", "version": "test-version"
        }
        assert SonarAdapter().get_version() == "test-version"


def test_server_not_ready():
    with patch("integrations.sonar.requests.get") as get:
        get.return_value.json.return_value = {"status": "DOWN"}
        with pytest.raises(RuntimeError):
            SonarAdapter().get_version()
def test_private_token_loading(tmp_path):
    folder = tmp_path / ".config/nightops-ai"
    folder.mkdir(parents=True)
    (folder / "sonar.token").write_text("dummy-token")

    with patch("integrations.sonar.Path.home", return_value=tmp_path), \
         patch("integrations.sonar.subprocess.run") as run:
        run.return_value = Mock(
            returncode=0, stdout="QUALITY GATE STATUS: PASSED"
        )
        assert SonarAdapter().analyze()["status"] == "passed"
        assert run.call_args.kwargs["env"]["SONAR_TOKEN"] == "dummy-token"
