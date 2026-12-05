"""
Local HTTP server for the dashboard (standard library only).

Because this page can start scans and apply fixes, it is locked down:
  * listens on 127.0.0.1 only
  * the Host header must be this server (blocks DNS-rebinding)
  * every API call needs the per-session token that only the served page contains
  * POSTs must be JSON, same-origin, and small
  * the page can only choose booleans/enums; targets, paths and commands live in tasks.py
  * the report is served with a sandboxing Content-Security-Policy
"""

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from dashboard import tasks
from dashboard.page import render_page
from dashboard.state import RunState

MAX_BODY = 4096


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, cfg: tasks.Config):
        super().__init__(("127.0.0.1", port), Handler)
        self.cfg, self.state = cfg, RunState()
        self.token = secrets.token_urlsafe(24)

    def start(self, kind: str, options: Dict[str, Any], steps, target, *args) -> bool:
        if not self.state.try_start(kind, options, steps):
            return False
        threading.Thread(target=target, args=(self.cfg, self.state) + args, daemon=True).start()
        return True


class Handler(BaseHTTPRequestHandler):
    server_version = "JanusDashboard"
    sys_version = ""

    # ---- helpers ----
    def _send(self, status: int, body, content_type: str = "application/json", extra: Optional[Dict] = None):
        data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _err(self, status: int, message: str):
        self._send(status, {"error": message})

    def _host_ok(self) -> bool:
        port = self.server.server_port
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _token_ok(self, query_token: Optional[str] = None) -> bool:
        supplied = self.headers.get("X-JANUS-Token") or query_token or ""
        return hmac.compare_digest(supplied.encode(), self.server.token.encode())

    def _json_body(self) -> Optional[Dict[str, Any]]:
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self._err(415, "JSON required")
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self._err(413, "body too large")
            return None
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._err(400, "invalid JSON")
            return None
        if not isinstance(body, dict):
            self._err(400, "JSON object required")
            return None
        return body

    @staticmethod
    def _options(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        live, execute, model = body.get("live", True), body.get("execute", True), body.get("model", "stub")
        if not (isinstance(live, bool) and isinstance(execute, bool) and model in ("stub", "anthropic")):
            return None
        return {"live": live, "execute": execute, "model": model}

    def log_message(self, fmt, *args):
        pass

    # ---- routes ----
    def do_GET(self):                                   # noqa: N802
        if not self._host_ok():
            return self._err(403, "bad host")
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/":
            nonce = secrets.token_urlsafe(16)
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                   "connect-src 'self'; frame-src 'self'; img-src data:; base-uri 'none'; form-action 'none'")
            return self._send(200, render_page(self.server.token, nonce), "text/html",
                              {"Content-Security-Policy": csp, "X-Frame-Options": "DENY"})
        if not self._token_ok((q.get("t") or [None])[0]):
            return self._err(403, "bad token")
        if url.path == "/api/state":
            snap = self.server.state.snapshot()
            snap["llm"] = tasks.llm_available()
            return self._send(200, snap)
        if url.path == "/api/result":
            return self._send(200, tasks.condensed_result(self.server.cfg) or {"findings": []})
        if url.path == "/report":
            path = self.server.cfg.case_dir / "reasoning" / "report.html"
            if not path.exists():
                return self._send(200, "<p style='font-family:sans-serif'>No report yet. Run the demo first.</p>",
                                  "text/html", {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox"})
            body = path.read_bytes()
            theme = (q.get("theme") or [""])[0]
            if theme in ("dark", "light"):               # a fixed choice from our own two-value list
                body = body.replace(b'<html lang="en">', f'<html lang="en" data-theme="{theme}">'.encode(), 1)
            return self._send(200, body, "text/html",
                              {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox"})
        self._err(404, "not found")

    def do_POST(self):                                  # noqa: N802
        if not self._host_ok():
            return self._err(403, "bad host")
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host')}":
            return self._err(403, "bad origin")
        if not self._token_ok():
            return self._err(403, "bad token")
        body = self._json_body()
        if body is None:
            return
        srv, path = self.server, urlparse(self.path).path

        if path in ("/api/run", "/api/benchmark"):
            opts = self._options(body)
            if opts is None:
                return self._err(400, "invalid options")
            if opts["model"] == "anthropic" and not tasks.llm_available()["anthropic"]:
                return self._err(400, "ANTHROPIC_API_KEY is not set on this computer")
            if path == "/api/run":
                ok = srv.start("demo", opts, tasks.DEMO_STEPS, tasks.run_demo, opts)
            else:
                ok = srv.start("benchmark", opts, tasks.BENCH_STEPS, tasks.run_benchmark, opts)
            return self._send(202, {"started": True}) if ok else self._err(409, "a run is already in progress")
        if path == "/api/rescan":
            if not srv.state.can_rescan:
                return self._err(409, "nothing to re-scan: run the demo with the live scan and fix enabled first")
            ok = srv.start("rescan", {}, tasks.RESCAN_STEPS, tasks.run_rescan)
            return self._send(202, {"started": True}) if ok else self._err(409, "a run is already in progress")
        if path == "/api/reset":
            if srv.state.status == "running":
                return self._err(409, "a run is in progress")
            srv.state.reset()
            tasks.clear_data(srv.cfg)
            return self._send(200, {"reset": True})
        self._err(404, "not found")


def make_server(port: int = 8750, repo_root: Optional[Path] = None, data_root: Optional[Path] = None) -> DashboardServer:
    repo = Path(repo_root or Path(__file__).resolve().parent.parent)
    data = Path(data_root or repo / "data" / "dashboard")
    return DashboardServer(port, tasks.Config(repo, data))
