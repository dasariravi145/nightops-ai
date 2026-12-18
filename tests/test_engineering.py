"""Test controlled engineering operations."""

import pytest

from agents.developer import Developer
from agents.reviewer import Reviewer


def test_approved_write(tmp_path):
    result = Developer().write_file(
        str(tmp_path), "sandbox/test.md", "Safe documentation", approved=True
    )
    assert result["status"] == "written"
    assert (tmp_path / "sandbox/test.md").read_text() == "Safe documentation"


def test_unapproved_write(tmp_path):
    with pytest.raises(PermissionError):
        Developer().write_file(str(tmp_path), "test.md", "Denied")
    assert not (tmp_path / "test.md").exists()


def test_protected_write(tmp_path):
    with pytest.raises(PermissionError):
        Developer().write_file(str(tmp_path), ".env", "Denied", approved=True)


def test_invalid_workspace(tmp_path):
    missing = str(tmp_path / "missing")
    with pytest.raises(ValueError):
        Developer().write_file(missing, "test.md", "Text")
    with pytest.raises(ValueError):
        Reviewer().review(missing, [])


def test_clean_review(tmp_path):
    (tmp_path / "test.md").write_text("Safe documentation")
    result = Reviewer().review(str(tmp_path), ["test.md"])
    assert result["status"] == "review_passed"
    assert result["approval"] is False


def test_flagged_review(tmp_path):
    (tmp_path / "test.md").write_text('password = "dummy"')
    (tmp_path / "binary.md").write_bytes(b"\xff")

    result = Reviewer().review(str(tmp_path), ["test.md", "missing.md", ".env", "binary.md"])

    assert result["status"] == "review_flagged"
    assert len(result["findings"]) == 4
