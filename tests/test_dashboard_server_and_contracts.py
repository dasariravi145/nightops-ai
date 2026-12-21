"""Focused tests for NIGHTOPS AI Command Center backend, security, and exports."""

import json
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from agents import audit
from agents.contracts import ApprovedScope
from agents.dashboard_contracts import (
    MAX_RECENT_EVENTS,
    build_command_center_snapshot,
    render_morning_report_markdown,
)
from agents.tx_journal import TransactionJournal
from agents.workflow_state import WorkflowStateStore
from integrations import budget, control
from run_dashboard import (
    DASHBOARD_DIR,
    create_dashboard_server,
    validate_loopback_host,
    validate_unprivileged_port,
)


class TestDashboardServerAndContracts(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "logs").mkdir()
        (self.root / "tasks").mkdir()
        (self.root / "sandbox").mkdir()
        (self.root / "tasks" / "queue.json").write_text(
            json.dumps(
                [
                    {
                        "id": "Q-1",
                        "description": "Inspect <script>alert(1)</script> safely",
                        "path": "sandbox/note.md",
                        "approved": True,
                    }
                ]
            ),
            encoding="utf-8",
        )
        self.patches = [
            patch.object(audit, "LOG_FILE", self.root / "logs" / "events.jsonl"),
            patch.object(budget, "BUDGET_FILE", self.root / "logs" / "ai-budget.json"),
            patch.object(budget, "LEDGER_FILE", self.root / "logs" / "ai-budget-ledger.json"),
            patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
            patch.object(control, "STOP_FILE", self.root / "logs" / "STOP"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def _start_server(self, *, allow_preview: bool = False):
        server = create_dashboard_server(
            host="127.0.0.1",
            port=0,
            workspace=self.root,
            assets_dir=DASHBOARD_DIR,
            allow_preview=allow_preview,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        return server, thread, base_url

    def test_empty_logs_snapshot_and_missing_evidence_honesty(self):
        snap = build_command_center_snapshot(self.root)
        self.assertEqual(snap["overall_state"], "not_started")
        self.assertFalse(snap["runtime_evidence_available"])
        self.assertFalse(snap["is_demo_preview"])
        self.assertEqual(snap["security_and_quality"]["tests"]["status"], "unavailable")
        self.assertEqual(
            snap["security_and_quality"]["sonar_quality_gate"]["status"], "unavailable"
        )
        # Must never create stray lock files when inspecting empty logs directory
        self.assertFalse((self.root / "logs" / "ai-budget.lock").exists())

        md = render_morning_report_markdown(snap["morning_report"])
        self.assertIn("# NIGHTOPS AI — Morning Report", md)
        self.assertIn("not_started", md)

    def test_corrupt_runtime_files_fail_gracefully_without_crashing(self):
        (self.root / "logs" / "workflow-state.json").write_text("{corrupt json", encoding="utf-8")
        (self.root / "logs" / "tx-journal.json").write_text("{bad tx", encoding="utf-8")
        (self.root / "logs" / "events.jsonl").write_text(
            "not-json\n"
            + json.dumps(
                {
                    "timestamp": "2026-12-20T00:00:00+00:00",
                    "task_id": "T-1",
                    "event": "recovery_completed",
                    "agent": "orchestrator",
                    "token": "squ_hidden_secret_1234",
                    "details": f"Path {self.root / 'sandbox'} Bearer topsecret-99999999",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (self.root / "logs" / "ai-budget-ledger.json").write_text("{bad ledger", encoding="utf-8")

        snap = build_command_center_snapshot(self.root)
        self.assertEqual(snap["overall_state"], "recovery_required")
        self.assertTrue(snap["diagnostics"]["state_corrupt"])
        self.assertTrue(snap["diagnostics"]["tx_corrupt"])
        self.assertTrue(snap["diagnostics"]["budget_corrupt"])
        self.assertEqual(snap["diagnostics"]["audit_corrupt_count"], 1)

        serialized = json.dumps(snap)
        self.assertNotIn("squ_hidden_secret_1234", serialized)
        self.assertNotIn("topsecret-99999999", serialized)
        self.assertNotIn(str(self.root), serialized)

    def test_http_security_routes_headers_and_bounded_activity(self):
        # Populate 250 audit events to verify bounded activity cap <= MAX_RECENT_EVENTS
        lines = [
            json.dumps(
                {
                    "timestamp": f"2026-12-20T00:00:{idx % 60:02d}+00:00",
                    "task_id": f"T-{idx}",
                    "event": "quality_pipeline_completed",
                    "agent": "reviewer" if idx % 2 == 0 else "tester",
                    "details": f"Authorization: Bearer tok-{idx:08d} ok",
                }
            )
            for idx in range(250)
        ]
        (self.root / "logs" / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

        store = WorkflowStateStore(
            state_file=self.root / "logs" / "workflow-state.json",
            sync_legacy=False,
        )
        sess = store.create_session("T-249")
        store.mark_stage_completed(
            "T-249",
            "repo_inspection",
            idempotency_key=f"T-249:{sess.session_id}:repo_inspection:v1",
            final_status="awaiting_approval",
        )

        # Ensure tx_journal prepares cleanly in a different test when needed
        scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("sandbox/note.md",),
            allowed_operations=("read",),
            requires_human_approval=True,
            approved_by_human=True,
        )
        tx = TransactionJournal(self.root)
        tx.prepare(
            task_id="T-249",
            session_id=sess.session_id,
            scope=scope,
            proposed_contents={"sandbox/note.md": "hello\n"},
        )
        tx.clear()

        server, thread, base_url = self._start_server(allow_preview=False)
        try:
            # 1. Serve index.html & inspect security headers
            with urlopen(f"{base_url}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("NIGHTOPS AI", html)
                self.assertIn("Content-Security-Policy", resp.headers)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store, max-age=0")
                self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))

            # 2. Static assets and API endpoints
            for path in ("/styles.css", "/app.js", "/api/health", "/api/snapshot"):
                with urlopen(f"{base_url}{path}", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

            # 3. Bounded activity + filtering + secret redaction
            with urlopen(
                f"{base_url}/api/activity?limit=999&agent=reviewer", timeout=5
            ) as resp:
                act = json.loads(resp.read().decode("utf-8"))
                self.assertLessEqual(act["count"], MAX_RECENT_EVENTS)
                self.assertTrue(act["truncated"])
                self.assertTrue(all(ev["agent"] == "reviewer" for ev in act["events"]))
                self.assertNotIn("tok-00000248", json.dumps(act))

            # 4. Morning Report JSON + Markdown export + preview disabled by default
            with urlopen(f"{base_url}/api/morning-report?preview=demo", timeout=5) as resp:
                rep = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(rep["is_demo_preview"])
            with urlopen(f"{base_url}/api/morning-report?format=markdown", timeout=5) as resp:
                md_text = resp.read().decode("utf-8")
                self.assertIn("# NIGHTOPS AI — Morning Report", md_text)
                self.assertIn("T-249", md_text)

            # 5. Route allowlist, traversal rejection, Host rejection, method restrictions
            for blocked in ("/README.md", "/logs/events.jsonl", "/.env"):
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(f"{base_url}{blocked}", timeout=5)
                self.assertEqual(ctx.exception.code, 404)

            for traversal in ("/../run_dashboard.py", "/%2e%2e/secrets"):
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(f"{base_url}{traversal}", timeout=5)
                self.assertEqual(ctx.exception.code, 400)

            bad_host_req = Request(
                f"{base_url}/api/health",
                headers={"Host": f"evil.example:{server.server_address[1]}"},
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(bad_host_req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)

            for method in ("POST", "PUT", "DELETE"):
                req = Request(f"{base_url}/api/snapshot", method=method, data=b"{}")
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 405)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_frontend_payload_size_xss_safety_and_bind_validation(self):
        with self.assertRaises(ValueError):
            validate_loopback_host("0.0.0.0")
        with self.assertRaises(ValueError):
            validate_unprivileged_port(80, allow_ephemeral=False)

        assets = [DASHBOARD_DIR / name for name in ("index.html", "styles.css", "app.js")]
        total_bytes = sum(p.stat().st_size for p in assets)
        self.assertLess(total_bytes, 250 * 1024)

        js_src = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js_src)
        self.assertNotIn("outerHTML", js_src)
        self.assertNotIn("insertAdjacentHTML", js_src)
        self.assertIn("buildApiQuery", js_src)
        self.assertIn("fetchSelectedMorningReport", js_src)
        self.assertIn("activeMorningReport", js_src)

    def test_morning_report_session_selection_historical_metrics_and_exports(self):
        from agents.telemetry import (
            parse_pytest_counts,
            parse_ruff_findings,
            record_telemetry_observation,
        )

        with TemporaryDirectory() as tmp:
            ws = Path(tmp)
            logs_dir = ws / "logs"
            (logs_dir / "change-proposals").mkdir(parents=True)
            (logs_dir / "omega-checkpoints").mkdir(parents=True)
            (logs_dir / "ai-budget.json").write_text('{"omega": 12, "tirion": 10}', encoding="utf-8")

            # Seed 3 sessions in events.jsonl:
            # 1) legacy interrupted session-1 without telemetry observation
            # 2) full six-hour session-2 (sess-six-hr) with historical telemetry
            # 3) latest 180s session-3 (sess-latest)
            events = [
                {"timestamp": "2026-12-18T17:33:42+00:00", "task_id": "SYSTEM", "event": "scheduler_started", "agent": "orchestrator", "details": "Six-hour legacy start"},
                {"timestamp": "2026-12-18T17:43:24+00:00", "task_id": "SYSTEM", "event": "scheduler_stopped", "agent": "orchestrator", "details": "Stopped by operator"},
                {"timestamp": "2026-12-21T02:00:06+00:00", "task_id": "SYSTEM", "event": "scheduler_started", "agent": "orchestrator", "details": "session_id=sess-six-hr window=23400s mode=offline"},
                {"timestamp": "2026-12-21T02:05:00+00:00", "task_id": "ENG-6H-001", "event": "discovered_task_omega_completed", "agent": "orchestrator", "outcome": "completed_investigation"},
                {"timestamp": "2026-12-21T08:29:40+00:00", "task_id": "SYSTEM", "event": "scheduler_stopped", "agent": "orchestrator", "details": "Elapsed seconds: 23400"},
                {"timestamp": "2026-12-21T17:27:41+00:00", "task_id": "SYSTEM", "event": "scheduler_started", "agent": "orchestrator", "details": "session_id=sess-latest window=180s mode=offline"},
                {"timestamp": "2026-12-21T17:30:45+00:00", "task_id": "ENG-LATEST-1", "event": "discovered_task_omega_completed", "agent": "orchestrator", "outcome": "completed_investigation"},
                {"timestamp": "2026-12-21T17:30:45+00:00", "task_id": "SYSTEM", "event": "scheduler_stopped", "agent": "orchestrator", "details": "Elapsed seconds: 180"},
            ]
            (logs_dir / "events.jsonl").write_text(
                "\n".join(json.dumps(ev) for ev in events) + "\n",
                encoding="utf-8",
            )

            task_keys = [f"ENG-6H-{idx:03d}:1" for idx in range(1, 25)]
            (logs_dir / "sessions.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "active_session_id": None,
                        "sessions": [
                            {
                                "session_id": "sess-six-hr",
                                "started_at": "2026-12-21T02:00:06.544101+00:00",
                                "stopped_at": "2026-12-21T08:29:39.018924+00:00",
                                "measured_active_seconds": 23372,
                                "configured_duration_seconds": 23400,
                                "qualifies_six_hour_window": True,
                                "mode": "offline",
                                "process_state": "completed",
                                "completion_reason": "execution_window_elapsed",
                                "tasks_attempted": 24,
                                "tasks_completed": 24,
                                "investigations_completed": 24,
                                "proposals_created": 0,
                                "verification_failures": 0,
                                "pending_approvals": 0,
                                "applied_changes": 0,
                                "recorded_task_keys": task_keys,
                            },
                            {
                                "session_id": "sess-latest",
                                "started_at": "2026-12-21T17:27:41+00:00",
                                "stopped_at": "2026-12-21T17:30:45+00:00",
                                "measured_active_seconds": 181,
                                "configured_duration_seconds": 180,
                                "qualifies_six_hour_window": False,
                                "mode": "offline",
                                "process_state": "completed",
                                "completion_reason": "execution_window_elapsed",
                                "tasks_attempted": 1,
                                "tasks_completed": 1,
                                "investigations_completed": 1,
                                "proposals_created": 0,
                                "verification_failures": 0,
                                "pending_approvals": 0,
                                "applied_changes": 0,
                                "recorded_task_keys": ["ENG-LATEST-1:1"],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Record historical telemetry for sess-six-hr, then newer current telemetry
            record_telemetry_observation(
                ws,
                session_id="sess-six-hr",
                mode="offline",
                tests_summary=parse_pytest_counts("210 passed in 50.0s"),
                ruff_summary=parse_ruff_findings("", passed=True),
                coverage_summary={"available": True, "line_coverage": 88.78, "files": []},
                sonar_probe={"sonar_local": {"available": True, "status": "passed", "new_measures": {"new_coverage": "81.4"}}},
            )
            record_telemetry_observation(
                ws,
                session_id="release-verify",
                mode="offline",
                tests_summary=parse_pytest_counts("241 passed in 73.0s"),
                ruff_summary=parse_ruff_findings("", passed=True),
                coverage_summary={"available": True, "line_coverage": 88.09, "files": []},
                sonar_probe={"sonar_local": {"available": True, "status": "passed", "new_measures": {"new_coverage": "81.5"}}},
            )

            server = create_dashboard_server(port=0, workspace=ws)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base_url = f"http://127.0.0.1:{server.server_address[1]}"

                # 1) Selecting 6h session by session_key ("session-2") or session_id ("sess-six-hr")
                for selector in ("session-2", "sess-six-hr"):
                    with urlopen(f"{base_url}/api/morning-report?session={selector}", timeout=5) as resp:
                        rep = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(rep["report_scope"], "session")
                    self.assertEqual(rep["session_overview"]["session_id"], "sess-six-hr")
                    self.assertTrue(rep["session_overview"]["full_six_hour_completed"])
                    self.assertEqual(rep["execution_duration"]["elapsed_seconds"], 23372)
                    self.assertEqual(rep["execution_duration"]["configured_window_seconds"], 23400)
                    self.assertEqual(rep["operating_mode"], "offline")
                    self.assertEqual(rep["selected_session_counters"]["tasks_completed"], 24)
                    self.assertEqual(rep["selected_session_counters"]["investigations_completed"], 24)
                    self.assertEqual(rep["selected_session_counters"]["applied_changes"], 0)
                    self.assertTrue(rep["tests_executed"]["is_historical"])
                    self.assertEqual(rep["tests_executed"]["passed"], 210)
                    self.assertEqual(rep["coverage_summary"]["percent"], 88.78)
                    self.assertTrue(rep["quality_gate_results"]["is_historical"])
                    self.assertFalse(rep["current_quality_metrics"]["is_historical"])
                    self.assertEqual(rep["current_quality_metrics"]["tests"]["passed"], 241)

                # 2) Auto-refresh snapshot with ?session preserves selected 6h Morning Report
                with urlopen(f"{base_url}/api/snapshot?session=session-2", timeout=5) as resp:
                    snap = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(snap["selected_session_id"], "sess-six-hr")
                self.assertEqual(snap["morning_report"]["session_overview"]["session_id"], "sess-six-hr")
                self.assertEqual(snap["morning_report"]["selected_session_counters"]["tasks_completed"], 24)

                # 3) Markdown & CSV exports honor ?session=session-2
                with urlopen(f"{base_url}/api/morning-report?format=markdown&session=session-2", timeout=5) as resp:
                    md = resp.read().decode("utf-8")
                self.assertIn("sess-six-hr", md)
                self.assertIn("23372", md)
                self.assertIn("Completed Tasks Count:** 24", md)
                with urlopen(f"{base_url}/api/morning-report?format=csv&session=session-2", timeout=5) as resp:
                    csv_text = resp.read().decode("utf-8")
                self.assertIn("sess-six-hr", csv_text)
                self.assertIn("completed=24", csv_text)
                self.assertIn("investigations=24", csv_text)

                # 4) Legacy unobserved session ("session-1") stays explicitly unavailable for quality
                with urlopen(f"{base_url}/api/morning-report?session=session-1", timeout=5) as resp:
                    leg = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(leg["tests_executed"]["status"], "unavailable")
                self.assertIsNone(leg["coverage_summary"]["percent"])
                self.assertEqual(leg["quality_gate_results"]["status"], "unavailable")
                self.assertEqual(leg["current_quality_metrics"]["tests"]["passed"], 241)

                # 5) Latest session & "all" aggregate mode behave cleanly
                with urlopen(f"{base_url}/api/morning-report?session=session-3", timeout=5) as resp:
                    lat = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(lat["session_overview"]["session_id"], "sess-latest")
                self.assertFalse(lat["session_overview"]["full_six_hour_completed"])
                with urlopen(f"{base_url}/api/morning-report?session=all", timeout=5) as resp:
                    all_rep = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(all_rep["report_scope"], "all_recorded")

                # 6) Invalid and unknown session selectors reject fail-closed
                with self.assertRaises(HTTPError) as bad_ctx:
                    urlopen(f"{base_url}/api/morning-report?session=../bad", timeout=5)
                self.assertEqual(bad_ctx.exception.code, 400)
                with self.assertRaises(HTTPError) as nf_ctx:
                    urlopen(f"{base_url}/api/morning-report?session=sess-does-not-exist", timeout=5)
                self.assertEqual(nf_ctx.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
