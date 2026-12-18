"""Verify engineering diagnostics using isolated files."""

from agents.diagnostics import (
    inspect_coverage,
    inspect_events,
    inspect_python,
)


def test_python_diagnostics(tmp_path):
    (tmp_path / "valid.py").write_text("x = 1\n")
    (tmp_path / "invalid.py").write_text("def broken(\n")

    assert inspect_python(tmp_path) == {
        "checked": 2,
        "errors": 1,
    }


def test_missing_coverage(tmp_path):
    assert inspect_coverage(tmp_path) == {
        "available": False,
    }


def test_coverage_report(tmp_path):
    (tmp_path / "coverage.xml").write_text(
        '<coverage line-rate="0.9" lines-covered="90" lines-valid="100"/>'
    )

    result = inspect_coverage(tmp_path)

    assert result["line_coverage"] == 90.0
    assert result["lines_covered"] == 90
    assert result["lines_valid"] == 100


def test_event_counts(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()

    (logs / "events.jsonl").write_text(
        '{"event":"started"}\n{"event":"completed"}\n{"event":"started"}\n'
    )

    assert inspect_events(tmp_path) == {
        "started": 2,
        "completed": 1,
    }


def test_missing_events(tmp_path):
    assert inspect_events(tmp_path) == {}
