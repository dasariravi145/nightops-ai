"""Test task validation and persistent state."""

import pytest

from agents import locking, manifest, state


def valid_item():
    return {
        "id": "DOC-001",
        "description": "Prepare documentation",
        "path": "sandbox/test.md",
        "approved": True,
    }


def test_valid_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(manifest, "ROOT", tmp_path)
    queue = [valid_item()]
    assert manifest.validate_queue(queue) == queue


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("id", "invalid", ValueError),
        ("description", "", ValueError),
        ("approved", "yes", ValueError),
        ("path", "test.md", PermissionError),
        ("path", "sandbox/test.py", PermissionError),
    ],
)
def test_invalid_manifest(tmp_path, monkeypatch, field, value, error):
    monkeypatch.setattr(manifest, "ROOT", tmp_path)
    item = valid_item()
    item[field] = value

    with pytest.raises(error):
        manifest.validate_queue([item])


def test_duplicate_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(manifest, "ROOT", tmp_path)
    with pytest.raises(ValueError):
        manifest.validate_queue([valid_item(), valid_item()])


def test_invalid_queue():
    with pytest.raises(TypeError):
        manifest.validate_queue({})


def test_state_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "STATE_FILE", tmp_path / "state.json")
    assert state.load_state() == {}

    state.save_state({"DOC-001": "completed"})
    assert state.load_state() == {"DOC-001": "completed"}


def test_scheduler_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(locking, "LOCK_FILE", tmp_path / "scheduler.lock")

    with locking.scheduler_lock(), pytest.raises(RuntimeError), locking.scheduler_lock():
        pass

    with locking.scheduler_lock():
        pass
