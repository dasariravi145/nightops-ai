"""Read-only, loopback-only local HTTP server for the NIGHTOPS AI Command Center."""

import argparse
import json
import os
import stat
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

from agents.dashboard_contracts import (
    MAX_RECENT_EVENTS,
    build_command_center_snapshot,
    build_morning_report_document,
    read_recent_audit_events,
    render_morning_report_csv,
    render_morning_report_markdown,
    validate_session_selector,
)
from agents.safety import _is_link_or_reparse
from integrations import control

ROOT = Path(__file__).resolve().parent
DASHBOARD_DIR = ROOT / "dashboard"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_RESPONSE_BYTES = 512 * 1024
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_TRUSTED_ASSET_SPECS: tuple[tuple[str, str], ...] = (
    ("index.html", "text/html; charset=utf-8"),
    ("styles.css", "text/css; charset=utf-8"),
    ("theme-init.js", "text/javascript; charset=utf-8"),
    ("app.js", "text/javascript; charset=utf-8"),
)

STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/theme-init.js": ("theme-init.js", "text/javascript; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

STATIC_RESPONSE_CONTENT_TYPES = frozenset(
    {
        "text/html; charset=utf-8",
        "text/css; charset=utf-8",
        "text/javascript; charset=utf-8",
    }
)

ALLOWED_RESPONSE_CONTENT_TYPES = frozenset(
    {
        "application/json; charset=utf-8",
        "text/markdown; charset=utf-8",
        "text/csv; charset=utf-8",
    }
)

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'none'; "
    "connect-src 'self'"
)


def validate_loopback_host(host: str, *, allow_container_bind: bool = False) -> str:
    """Enforce loopback-only binding unless explicit container bridge bind is enabled."""
    normalized = host.strip().lower()
    in_container = Path("/.dockerenv").is_file() or os.environ.get("NIGHTOPS_CONTAINER_RUNTIME") == "1"
    if normalized == "0.0.0.0" and allow_container_bind and in_container:
        return "0.0.0.0"
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError("Dashboard server must bind to a loopback address (127.0.0.1/localhost).")
    return host.strip()


def validate_unprivileged_port(port: int, *, allow_ephemeral: bool = True) -> int:
    """Validate TCP port is 0 (ephemeral) or an unprivileged user port (1024-65535)."""
    if type(port) is not int:
        raise ValueError("Port must be an integer.")
    if port == 0 and allow_ephemeral:
        return 0
    if not 1024 <= port <= 65535:
        raise ValueError("Port must be between 1024 and 65535.")
    return port


def _is_valid_host_header(host_header: str | None, expected_port: int) -> bool:
    """Reject missing, external, or DNS-rebinding Host headers strictly."""
    if not host_header or "," in host_header or any(ch.isspace() for ch in host_header):
        return False
    raw = host_header.strip().lower()
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            return False
        hostname = raw[1:end_bracket]
        remainder = raw[end_bracket + 1 :]
        port_part = remainder[1:] if remainder.startswith(":") else None
        if remainder and port_part is None:
            return False
    else:
        if ":" in raw:
            hostname, port_part = raw.split(":", 1)
        else:
            hostname, port_part = raw, None

    if hostname not in ALLOWED_LOOPBACK_HOSTS:
        return False
    return not (port_part is not None and (not port_part.isdigit() or int(port_part) != expected_port))


def _has_unsafe_path_tokens(raw_target: str) -> bool:
    """Detect encoded or raw path traversal, backslashes, and null bytes."""
    decoded = unquote(raw_target)
    for sample in (raw_target, decoded):
        if "\x00" in sample or "\\" in sample:
            return True
        path_only = urlsplit(sample).path
        segments = [seg for seg in path_only.split("/") if seg]
        if ".." in segments or "." in segments:
            return True
    return False


def _read_regular_asset_bytes(asset_path: Path) -> bytes:
    """Read a non-symlink regular file without following POSIX symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(asset_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Static dashboard asset must be a regular file.")
        chunks: list[bytes] = []
        total = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if total > MAX_RESPONSE_BYTES + 1:
                break
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_trusted_static_assets(
    assets_dir: Path,
) -> dict[str, tuple[bytes | None, str, str | None]]:
    """Preload explicitly allowlisted static dashboard assets with symlink/containment checks."""
    if _is_link_or_reparse(assets_dir):
        raise PermissionError("Dashboard assets directory cannot be a symlink or junction.")
    resolved_dir = assets_dir.resolve()
    if _is_link_or_reparse(resolved_dir):
        raise PermissionError("Resolved dashboard assets directory cannot be a symlink.")

    loaded: dict[str, tuple[bytes | None, str, str | None]] = {}
    for asset_name, mime_type in _TRUSTED_ASSET_SPECS:
        raw_path = resolved_dir / asset_name
        if not raw_path.exists():
            loaded[asset_name] = (None, mime_type, "asset_not_found")
            continue
        if _is_link_or_reparse(raw_path):
            loaded[asset_name] = (None, mime_type, "asset_not_found")
            continue
        resolved = raw_path.resolve()
        if (
            not resolved.is_relative_to(resolved_dir)
            or resolved.parent != resolved_dir
            or resolved.name != asset_name
            or not resolved.is_file()
        ):
            loaded[asset_name] = (None, mime_type, "asset_not_found")
            continue
        try:
            content = _read_regular_asset_bytes(resolved)
        except (OSError, PermissionError):
            loaded[asset_name] = (None, mime_type, "asset_read_failed")
            continue
        loaded[asset_name] = (content, mime_type, None)
    return loaded


class DashboardHTTPServer(ThreadingHTTPServer):
    """Loopback-only HTTP server carrying immutable workspace configuration."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        workspace: Path,
        assets_dir: Path,
        allow_preview: bool = False,
    ) -> None:
        self.workspace = workspace.resolve()
        if _is_link_or_reparse(assets_dir):
            raise PermissionError("Dashboard assets directory cannot be a symlink or junction.")
        self.assets_dir = assets_dir.resolve()
        self.static_assets = _load_trusted_static_assets(self.assets_dir)
        self.allow_preview = allow_preview
        super().__init__(server_address, handler_cls)


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """Strict allowlisted read-only HTTP handler with security headers."""

    server_version = "NIGHTOPS-Dashboard/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stdout request spam during tests and local runs.
        return

    def _send_security_headers(self, *, is_static: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store, max-age=0")
        if not is_static:
            self.send_header("X-Download-Options", "noopen")

    def _write_static_asset(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        head_only: bool = False,
    ) -> None:
        """Write preloaded, startup-verified immutable static HTML/CSS/JS assets."""
        if content_type not in STATIC_RESPONSE_CONTENT_TYPES:
            raise ValueError("Unsupported static asset content type.")
        if not isinstance(body, bytes):
            raise TypeError("Static asset body must be immutable bytes.")
        if len(body) > MAX_RESPONSE_BYTES:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "response_too_large"},
                head_only=head_only,
            )
            return

        self.send_response(status)
        self._send_security_headers(is_static=True)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _write_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        """Write strictly non-HTML, non-script dynamic API and attachment payloads."""
        if content_type not in ALLOWED_RESPONSE_CONTENT_TYPES:
            raise ValueError("Unsupported non-executable API response content type.")
        if not isinstance(body, bytes):
            raise TypeError("Response body must be immutable bytes.")

        if len(body) > MAX_RESPONSE_BYTES:
            payload = json.dumps({"error": "response_too_large"}).encode("utf-8")
            self.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
            self._send_security_headers(is_static=False)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if not head_only:
                self.wfile.write(payload)
            return

        sanitized_headers: list[tuple[str, str]] = []
        if extra_headers:
            for key, val in extra_headers.items():
                if any(ch in key or ch in val for ch in ("\r", "\n", "\x00")):
                    raise ValueError("Invalid response header characters.")
                sanitized_headers.append((key, val))

        self.send_response(status)
        self._send_security_headers(is_static=False)
        for key, val in sanitized_headers:
            self.send_header(key, val)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_json(
        self, status: int, data: dict[str, Any], *, head_only: bool = False
    ) -> None:
        raw_json = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        # Apply lossless RFC 8259 Unicode escapes for HTML/JS-sensitive delimiters
        # so dynamic JSON bytes never carry raw markup tags while decoding identically.
        safe_json = (
            raw_json.replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        encoded = safe_json.encode("utf-8")
        self._write_bytes(
            status,
            encoded,
            "application/json; charset=utf-8",
            head_only=head_only,
        )

    def _reject_disallowed_method(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if raw_len and raw_len.isdigit():
            to_drain = min(int(raw_len), 65536)
            if to_drain > 0:
                self.rfile.read(to_drain)
        self.close_connection = True
        self._write_bytes(
            HTTPStatus.METHOD_NOT_ALLOWED,
            json.dumps({"error": "method_not_allowed", "read_only": True}).encode("utf-8"),
            "application/json; charset=utf-8",
            extra_headers={"Allow": "GET, HEAD", "Connection": "close"},
        )

    def do_POST(self) -> None:
        self._reject_disallowed_method()

    def do_PUT(self) -> None:
        self._reject_disallowed_method()

    def do_DELETE(self) -> None:
        self._reject_disallowed_method()

    def do_PATCH(self) -> None:
        self._reject_disallowed_method()

    def do_OPTIONS(self) -> None:
        self._reject_disallowed_method()

    def do_HEAD(self) -> None:
        self._dispatch_get(head_only=True)

    def do_GET(self) -> None:
        self._dispatch_get(head_only=False)

    def _dispatch_get(self, *, head_only: bool) -> None:
        expected_port = self.server.server_port
        if not _is_valid_host_header(self.headers.get("Host"), expected_port):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden_host"}, head_only=head_only)
            return

        if _has_unsafe_path_tokens(self.path):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_path"}, head_only=head_only)
            return

        parsed = urlsplit(self.path)
        route = parsed.path or "/"
        query = parse_qs(parsed.query, keep_blank_values=False)

        if route in STATIC_ASSETS:
            self._serve_static(route, head_only=head_only)
            return

        srv: DashboardHTTPServer = self.server  # type: ignore[assignment]
        preview_requested = (
            srv.allow_preview and query.get("preview", [""])[0].lower() == "demo"
        )

        if route == "/api/health":
            snap = build_command_center_snapshot(srv.workspace, preview_demo=preview_requested)
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "read_only": True,
                    "overall_state": snap["overall_state"],
                    "emergency_stop_active": snap["emergency_control"]["stop_active"],
                    "runtime_evidence_available": snap["runtime_evidence_available"],
                    "preview_enabled": srv.allow_preview,
                    "is_demo_preview": snap["is_demo_preview"],
                },
                head_only=head_only,
            )
            return

        if route == "/api/snapshot":
            raw_session = (query.get("session") or query.get("session_id") or [None])[0]
            try:
                selected_session = validate_session_selector(raw_session)
                snap = build_command_center_snapshot(
                    srv.workspace,
                    preview_demo=preview_requested,
                    session_id=selected_session,
                )
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "invalid_session"}, head_only=head_only
                )
                return
            except KeyError:
                self._send_json(
                    HTTPStatus.NOT_FOUND, {"error": "session_not_found"}, head_only=head_only
                )
                return
            self._send_json(HTTPStatus.OK, snap, head_only=head_only)
            return

        if route == "/api/morning-report":
            fmt = query.get("format", ["json"])[0].lower()
            if fmt not in {"json", "markdown", "csv"}:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "invalid_format"}, head_only=head_only
                )
                return
            raw_session = (query.get("session") or query.get("session_id") or [None])[0]
            try:
                selected_session = validate_session_selector(raw_session)
                report = build_morning_report_document(
                    srv.workspace,
                    preview_demo=preview_requested,
                    session_id=selected_session,
                )
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "invalid_session"}, head_only=head_only
                )
                return
            except KeyError:
                self._send_json(
                    HTTPStatus.NOT_FOUND, {"error": "session_not_found"}, head_only=head_only
                )
                return
            if fmt == "markdown":
                md = render_morning_report_markdown(report).encode("utf-8")
                self._write_bytes(
                    HTTPStatus.OK,
                    md,
                    "text/markdown; charset=utf-8",
                    head_only=head_only,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="nightops-morning-report.md"'
                    },
                )
                return
            if fmt == "csv":
                csv_bytes = render_morning_report_csv(report).encode("utf-8")
                self._write_bytes(
                    HTTPStatus.OK,
                    csv_bytes,
                    "text/csv; charset=utf-8",
                    head_only=head_only,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="nightops-morning-report.csv"'
                    },
                )
                return
            self._send_json(HTTPStatus.OK, report, head_only=head_only)
            return

        if route == "/api/activity":
            self._serve_activity(srv.workspace, query, preview_requested, head_only=head_only)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head_only=head_only)

    def _serve_static(self, route: str, *, head_only: bool) -> None:
        if route in {"/", "/index.html"}:
            asset_key = "index.html"
        elif route == "/styles.css":
            asset_key = "styles.css"
        elif route == "/theme-init.js":
            asset_key = "theme-init.js"
        elif route == "/app.js":
            asset_key = "app.js"
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head_only=head_only)
            return

        srv: DashboardHTTPServer = self.server  # type: ignore[assignment]
        content, content_type, err_code = srv.static_assets[asset_key]
        if err_code == "asset_read_failed":
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "asset_read_failed"},
                head_only=head_only,
            )
            return
        if err_code is not None or content is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "asset_not_found"}, head_only=head_only)
            return
        self._write_static_asset(HTTPStatus.OK, content, content_type, head_only=head_only)

    def _serve_activity(
        self,
        workspace: Path,
        query: dict[str, list[str]],
        preview_requested: bool,
        *,
        head_only: bool,
    ) -> None:
        raw_limit = query.get("limit", ["100"])[0]
        try:
            limit = max(1, min(int(raw_limit), MAX_RECENT_EVENTS))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_limit"}, head_only=head_only)
            return

        if preview_requested:
            snap = build_command_center_snapshot(workspace, preview_demo=True)
            events = list(snap["recent_activity"])
            corrupt_count = 0
            truncated = False
        else:
            audit_res = read_recent_audit_events(workspace, limit=MAX_RECENT_EVENTS)
            events = audit_res["events"]
            corrupt_count = audit_res["corrupt_count"]
            truncated = audit_res["truncated"]

        agent_filter = query.get("agent", [""])[0].strip().lower()
        severity_filter = query.get("severity", [""])[0].strip().lower()
        task_filter = query.get("task", [""])[0].strip().lower()
        from_ts = query.get("from", [""])[0].strip()
        to_ts = query.get("to", [""])[0].strip()
        search_q = query.get("q", [""])[0].strip().lower()

        filtered = []
        for ev in events:
            if agent_filter and str(ev.get("agent") or "").lower() != agent_filter:
                continue
            if severity_filter and str(ev.get("severity") or "").lower() != severity_filter:
                continue
            if task_filter and task_filter not in str(ev.get("task_id") or "").lower():
                continue
            ev_ts = str(ev.get("timestamp") or "")
            if from_ts and ev_ts and ev_ts < from_ts:
                continue
            if to_ts and ev_ts and ev_ts > to_ts:
                continue
            if search_q:
                blob = " ".join(
                    str(ev.get(k) or "")
                    for k in ("task_id", "event", "agent", "details", "human_approval_status")
                ).lower()
                if search_q not in blob:
                    continue
            filtered.append(ev)

        bounded = filtered[-limit:]
        # Enforce strict response byte cap on activity list
        while len(json.dumps({"events": bounded}).encode("utf-8")) > MAX_RESPONSE_BYTES - 4096:
            if len(bounded) <= 1:
                break
            bounded = bounded[len(bounded) // 2 :]
            truncated = True

        self._send_json(
            HTTPStatus.OK,
            {
                "events": bounded,
                "count": len(bounded),
                "total_matched": len(filtered),
                "truncated": truncated,
                "corrupt_lines_skipped": corrupt_count,
                "is_demo_preview": preview_requested,
            },
            head_only=head_only,
        )


def create_dashboard_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    workspace: Path | None = None,
    assets_dir: Path | None = None,
    allow_preview: bool = False,
    allow_container_bind: bool = False,
) -> DashboardHTTPServer:
    """Create configured loopback HTTP server instance without binding external interfaces."""
    safe_host = validate_loopback_host(host, allow_container_bind=allow_container_bind)
    safe_port = validate_unprivileged_port(port, allow_ephemeral=True)
    ws = (workspace or control.ROOT).resolve()
    assets = (assets_dir or DASHBOARD_DIR).resolve()
    return DashboardHTTPServer(
        (safe_host, safe_port),
        DashboardRequestHandler,
        workspace=ws,
        assets_dir=assets,
        allow_preview=allow_preview,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Start read-only NIGHTOPS AI Engineering Command Center HTTP server."
    )
    parser.add_argument(
        "--host", default=DEFAULT_HOST, help="Loopback bind address (default 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help="Unprivileged port (default 8765)"
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=ROOT,
        help="Workspace directory containing logs/ and tasks/.",
    )
    parser.add_argument(
        "--demo-preview",
        action="store_true",
        help="Enable opt-in clearly labeled ?preview=demo design preview endpoint.",
    )
    parser.add_argument(
        "--allow-container-bind",
        action="store_true",
        help="Allow 0.0.0.0 container namespace binding only inside verified Docker containers.",
    )
    args = parser.parse_args(argv)

    validate_unprivileged_port(args.port, allow_ephemeral=False)
    server = create_dashboard_server(
        host=args.host,
        port=args.port,
        workspace=args.workspace,
        allow_preview=args.demo_preview,
        allow_container_bind=args.allow_container_bind,
    )
    url = urlunsplit(("http", f"{server.server_address[0]}:{server.server_address[1]}", "/", "", ""))
    sys.stdout.write(f"NIGHTOPS AI Command Center serving read-only evidence at {url}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
