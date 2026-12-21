"""Offline tests for the Omega Python worker boundary."""

import io
import json
from unittest.mock import Mock

import pytest

from omega_runtime import python_worker_bridge as worker


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", {}),
        ("   ", {}),
        ('{"description":"test"}', {"description": "test"}),
    ],
)
def test_read_payload(monkeypatch, raw, expected):
    monkeypatch.setattr(worker.sys, "stdin", io.StringIO(raw))
    assert worker._read_stdin_payload() == expected


@pytest.mark.parametrize("raw", ["[]", "null", "42", '"text"', "{"])
def test_reject_invalid_payload(monkeypatch, raw):
    monkeypatch.setattr(worker.sys, "stdin", io.StringIO(raw))
    with pytest.raises((ValueError, TypeError)):
        worker._read_stdin_payload()


@pytest.mark.parametrize("blocked", ["stop", "legacy", "transaction"])
def test_safety_prerequisites(monkeypatch, tmp_path, blocked):
    stop = tmp_path / "STOP"
    journal = tmp_path / "rollback.json"
    monkeypatch.setattr(worker, "STOP_FILE", stop)
    monkeypatch.setattr(worker, "JOURNAL", journal)
    transaction = Mock()
    transaction.has_unresolved.return_value = blocked == "transaction"
    monkeypatch.setattr(
        worker, "TransactionJournal", Mock(return_value=transaction)
    )
    if blocked == "stop":
        stop.touch()
    elif blocked == "legacy":
        journal.touch()
    with pytest.raises(RuntimeError):
        worker._check_safety_prerequisites()


@pytest.fixture
def safe_worker(monkeypatch):
    monkeypatch.setattr(worker, "_check_safety_prerequisites", Mock())


def test_inspect_without_network(monkeypatch, safe_worker):
    monkeypatch.setattr(
        worker, "collect_evidence", Mock(return_value='{"files": 5}')
    )
    monkeypatch.setattr(worker, "coverage_gaps", Mock(return_value=[]))
    monkeypatch.setattr(worker, "operating_mode", Mock(return_value="offline"))
    monkeypatch.setattr(worker, "unified_budget_status", Mock(return_value={}))
    sonar = Mock(side_effect=AssertionError("Unexpected Sonar call"))
    monkeypatch.setattr(worker, "SonarAdapter", sonar)
    result = worker._handle_inspect({"description": "<test>"})
    assert result["ok"] is True
    assert result["sonar"]["skipped"] is True
    assert "&lt;test&gt;" in result["fenced_task_description"]
    sonar.assert_not_called()


@pytest.mark.parametrize(
    ("status", "filesystem_ok", "expected"),
    [
        ("passed", True, True),
        ("failed", True, False),
        ("passed", False, False),
    ],
)
def test_worker_test_result(
    monkeypatch, safe_worker, status, filesystem_ok, expected
):
    tester = Mock()
    tester.run_checks.return_value = {"status": status}
    monkeypatch.setattr(worker, "Tester", Mock(return_value=tester))
    monkeypatch.setattr(
        worker, "filesystem_cycle", Mock(return_value={"safe": filesystem_ok})
    )
    assert worker._handle_test({})["ok"] is expected


@pytest.mark.parametrize("files", ["file.py", [42], None])
def test_review_rejects_invalid_files(safe_worker, files):
    with pytest.raises((ValueError, TypeError)):
        worker._handle_review({"changed_files": files})


def test_review_without_sonar(monkeypatch, safe_worker):
    reviewer = Mock()
    reviewer.review.return_value = {"status": "review_passed"}
    monkeypatch.setattr(worker, "Reviewer", Mock(return_value=reviewer))
    sonar = Mock(side_effect=AssertionError("Unexpected Sonar call"))
    monkeypatch.setattr(worker, "SonarAdapter", sonar)
    result = worker._handle_review({"changed_files": []})
    assert result["ok"] is True
    assert result["human_approval_required"] is True
    assert result["quality_gate"]["passed"] is False
    sonar.assert_not_called()


def test_tirion_dry_run_never_calls_provider(monkeypatch, safe_worker):
    provider = Mock(side_effect=AssertionError("Unexpected AI call"))
    monkeypatch.setattr(worker, "IsolatedTirionWorker", provider)
    result = worker._handle_tirion({"dry_run": True})
    assert result["status"] == "skipped_live_tirion"
    provider.assert_not_called()


def test_tirion_idempotency(monkeypatch, safe_worker):
    store = Mock()
    store.should_skip_idempotent.return_value = True
    monkeypatch.setattr(worker, "WorkflowStateStore", Mock(return_value=store))
    provider = Mock(side_effect=AssertionError("Unexpected AI call"))
    monkeypatch.setattr(worker, "IsolatedTirionWorker", provider)
    result = worker._handle_tirion({"idempotencyKey": "test-key"})
    assert result["duplicate_prevented"] is True
    provider.assert_not_called()


def test_main_unknown_action(monkeypatch, capsys):
    monkeypatch.setattr(worker.sys, "argv", ["worker", "unknown"])
    assert worker.main() == 2
    assert "Usage:" in capsys.readouterr().err


def test_main_invalid_json(monkeypatch, capsys):
    monkeypatch.setattr(worker.sys, "argv", ["worker", "inspect"])
    monkeypatch.setattr(worker.sys, "stdin", io.StringIO("{"))
    assert worker.main() == 1
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_main_success(monkeypatch, capsys):
    monkeypatch.setattr(worker.sys, "argv", ["worker", "inspect"])
    monkeypatch.setattr(worker.sys, "stdin", io.StringIO("{}"))
    monkeypatch.setitem(worker.HANDLERS, "inspect", Mock(return_value={"ok": True}))
    assert worker.main() == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True}
