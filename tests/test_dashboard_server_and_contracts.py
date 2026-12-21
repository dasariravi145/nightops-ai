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


if __name__ == "__main__":
    unittest.main()
