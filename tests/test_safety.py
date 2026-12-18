"""Verify workspace protection and rollback."""

import pytest

from agents import journal
from agents.safety import safe_target


@pytest.mark.parametrize(
    "path",
    [
        "../outside.md",
        ".git/config",
        ".venv/test.py",
        ".env",
        "sandbox/private.pem",
        "logs/events.jsonl",
    ],
)
def test_protected_paths(tmp_path, path):
    with pytest.raises(PermissionError):
        safe_target(str(tmp_path), path)


def test_symlink_rejected(tmp_path):
    link = tmp_path / "link.md"
    link.symlink_to(tmp_path / "target.md")

    with pytest.raises(PermissionError):
        safe_target(str(tmp_path), "link.md")


@pytest.mark.parametrize("existing", [True, False])
def test_rollback(tmp_path, monkeypatch, existing):
    monkeypatch.setattr(journal, "ROOT", tmp_path)
    monkeypatch.setattr(journal, "JOURNAL", tmp_path / "rollback.json")

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    target = sandbox / "test.md"

    if existing:
        target.write_text("Original")

    journal.prepare("sandbox/test.md")
    target.write_text("Modified")

    assert journal.recover()

    if existing:
        assert target.read_text() == "Original"
    else:
        assert not target.exists()

    assert not journal.JOURNAL.exists()
