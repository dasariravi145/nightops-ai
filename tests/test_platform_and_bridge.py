"""Focused tests for cross-platform safety, Omega bridge (mocked), and Tirion guardrails."""

import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from agents import audit, locking, workflow_state
from agents.contracts import ApprovedScope
from agents.orchestrator import Orchestrator, Task
from agents.platform_compat import exclusive_file_lock, parse_node_version, scrub_child_env
from agents.workflow import Workflow
from integrations import budget, omega_bridge, tirion
from integrations.process import run_process


class TestPlatformCompatAndBridge(unittest.TestCase):
    def test_cross_platform_lock_and_scheduler_lock_contention(self):
        with TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "scheduler.lock"
            with patch.object(locking, "LOCK_FILE", lock_path):
                with (
                    locking.scheduler_lock(),
                    self.assertRaises(RuntimeError),
                    locking.scheduler_lock(),
                ):
                    pass
                with locking.scheduler_lock():
                    pass

            blocking_lock = Path(tmp) / "budget.lock"
            with exclusive_file_lock(blocking_lock, blocking=True):
                pass
            self.assertTrue(blocking_lock.exists())

    def test_scrub_child_env_strips_secrets(self):
        dirty = {
            "PATH": os.environ.get("PATH", ""),
            "SONAR_TOKEN": "secret-sonar",
            "GEMINI_API_KEY": "secret-gemini",
            "FI_API_KEY": "secret-fi",
            "NIGHTSHIFT_SAFE": "ok",
        }
        cleaned = scrub_child_env(dirty)
        self.assertNotIn("SONAR_TOKEN", cleaned)
        self.assertNotIn("GEMINI_API_KEY", cleaned)
        self.assertNotIn("FI_API_KEY", cleaned)
        self.assertEqual(cleaned["NIGHTSHIFT_SAFE"], "ok")

    def test_run_process_cross_platform_and_budget_reserve(self):
        result = run_process([sys.executable, "-c", "print('OK')"], timeout=10)
        self.assertEqual(result.stdout.strip(), "OK")

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                patch.object(budget, "BUDGET_FILE", root / "ai-budget.json"),
                patch.object(budget, "LEDGER_FILE", root / "ai-budget-ledger.json"),
                patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
            ):
                budget.reserve("omega")
                self.assertEqual(budget.COUNTS["omega"], 1)

    def test_parse_node_version_and_omega_runtime_inspection(self):
        self.assertEqual(parse_node_version("v22.23.5\n"), (22, 23, 5))
        self.assertTrue(parse_node_version("v22.23.5") >= omega_bridge.MIN_NODE_VERSION)
        self.assertFalse(parse_node_version("v22.17.0") >= omega_bridge.MIN_NODE_VERSION)

        with patch.object(
            omega_bridge,
            "run_process",
            return_value=Mock(stdout="v22.23.5\n"),
        ):
            info = omega_bridge.inspect_omega_runtime()
            self.assertTrue(info["node_meets_minimum"])
            self.assertTrue(info["entrypoint_exists"])

    def test_mocked_omega_coordination_bridge_updates_state(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logs").mkdir()
            (root / "sandbox").mkdir()
            (root / "sandbox" / "note.md").write_text("hello", encoding="utf-8")

            store = workflow_state.WorkflowStateStore(
                state_file=root / "logs" / "workflow-state.json",
                sync_legacy=False,
            )
            fake_omega_stdout = json.dumps(
                {
                    "ok": True,
                    "mode": "dry-run",
                    "taskId": "TASK-201",
                    "workflowRunId": "wf_abc",
                    "status": "waiting",
                    "checkpointPath": "logs/omega-checkpoints/TASK-201.checkpoint.json",
                    "steps": [{"nodeId": "human_approval", "status": "waiting"}],
                }
            )
            with (
                patch.object(omega_bridge, "ROOT", root),
                patch.object(audit, "LOG_FILE", root / "logs" / "events.jsonl"),
                patch.object(
                    omega_bridge,
                    "collect_evidence",
                    return_value='{"total_files": 1}',
                ),
                patch.object(
                    omega_bridge,
                    "inspect_omega_runtime",
                    return_value={
                        "node_executable": "node",
                        "node_version": "v22.23.5",
                        "node_meets_minimum": True,
                        "entrypoint_exists": True,
                        "packages_installed": {
                            "omega-core": True,
                            "omega-sdk": True,
                            "omega-memory": True,
                        },
                        "ready": True,
                    },
                ),
                patch.object(
                    omega_bridge,
                    "run_process",
                    return_value=Mock(stdout=fake_omega_stdout),
                ) as run_mock,
            ):
                result = omega_bridge.run_omega_coordinated_workflow(
                    "TASK-201",
                    "Inspect repository",
                    approved_files=("sandbox/note.md",),
                    mode="dry-run",
                    state_store=store,
                )
                self.assertEqual(result["omega_output"]["status"], "waiting")
                cmd = run_mock.call_args.args[0]
                self.assertIn("--mode", cmd)
                self.assertIn("dry-run", cmd)

            saved = store.get_session("TASK-201")
            self.assertIsNotNone(saved)
            self.assertEqual(saved.status, "awaiting_approval")
            self.assertEqual(saved.omega_run_id, "wf_abc")

    def test_tirion_coding_command_enforces_shell_and_network_denials(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cmd = tirion.build_coding_command(root, "Implement bounded fix", max_model_requests=3)
            self.assertIn("--shell-sandbox", cmd)
            self.assertIn("required", cmd)
            self.assertIn("fail-on-ask", cmd)
            self.assertIn("--no-subagents", cmd)
            self.assertIn("shell", cmd)
            self.assertIn("webfetch", cmd)
            self.assertIn("websearch", cmd)

            # Reject missing approved_files scope
            empty_scope = ApprovedScope(
                workspace=str(root),
                allowed_files=(),
                allowed_operations=("read", "propose_patch"),
            )
            with self.assertRaises(PermissionError):
                tirion.run_tirion_coding_task(empty_scope, "Prompt")

            # Reject disallowed operation
            read_only_scope = ApprovedScope(
                workspace=str(root),
                allowed_files=("agents/example.py",),
                allowed_operations=("read",),
            )
            with self.assertRaises(PermissionError):
                tirion.run_tirion_coding_task(read_only_scope, "Prompt")

    def test_orchestrator_and_workflow_handoff_integration(self):
        with TemporaryDirectory() as tmp:
            task = Task("TASK-301", "Inspect repo")
            handoff = Orchestrator().create_handoff_contract(
                task,
                session_id="sess_301",
                from_agent="orchestrator",
                to_agent="investigator",
                stage="repo_inspection",
                workspace=tmp,
            )
            self.assertEqual(handoff.from_agent, "orchestrator")
            self.assertEqual(handoff.to_agent, "investigator")

            wf = Workflow()
            with (
                patch.object(wf, "checkpoint", return_value=None),
                patch.object(wf, "stage", return_value=None),
                patch.object(wf.orchestrator, "transition_and_record", return_value=task) as trans,
                patch(
                    "integrations.omega_bridge.run_omega_coordinated_workflow",
                    return_value={"omega_output": {"status": "waiting"}},
                ),
            ):
                out = wf.coordinate_with_omega(task)
                self.assertEqual(out["omega_output"]["status"], "waiting")
                trans.assert_called_once_with(task, "awaiting_approval")

    def test_mocked_tirion_execution_flag_preserves_legacy_api(self):
        with (
            patch("integrations.tirion.subprocess.check_output", return_value="workspace"),
            patch("integrations.tirion.run_process", return_value=Mock(stdout="Plan")),
            patch("integrations.tirion.reserve"),
        ):
            self.assertEqual(tirion.run_tirion("Hello"), "Plan")

    def test_run_process_cancellation_cleans_up(self):
        from integrations import control

        with (
            patch.object(control, "SESSION_DEADLINE", 0),
            self.assertRaises(control.ExecutionStopped),
        ):
            run_process([sys.executable, "-c", "print('never')"])


if __name__ == "__main__":
    unittest.main()
