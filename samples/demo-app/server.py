"""
Web front end for the INTENTIONALLY VULNERABLE demo app (lab use only).

It exposes app.py over HTTP so the DAST and fuzzing scanners have a running
application to test. It is vulnerable on purpose, like a debug-mode web app:
the SQL injection in login() is reachable from the URL, and unhandled errors
return the Python traceback.

Run (leave this window open):
    python samples/demo-app/server.py                 # http://127.0.0.1:5000

It only listens on this computer (127.0.0.1) and refuses anything else unless
you pass --allow-remote. Never expose it to a real network.

Endpoints:
    GET /                              plain-text index
    GET /health                        {"status": "ok"}
    GET /users                         [["admin", "admin"]]
    GET /login?username=..&password=.. {"role": "admin"} or 401 {"role": null}
"""

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as default_app  # noqa: E402


def require_loopback(host: str, allow_remote: bool = False) -> None:
    """This app is vulnerable on purpose, so it must not listen beyond this computer."""
    if allow_remote:
        return
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        raise SystemExit(f"Refusing to listen on {host}: this app is vulnerable on purpose. "
                         "Use 127.0.0.1, or pass --allow-remote if you really mean it.")


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoApp"          # no version number, so DAST does not flag a banner
    sys_version = ""

    def _send(self, status, body, content_type="application/json"):
        data = (body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):                   # noqa: N802 (http.server naming)
        url = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        mod = self.server.app_module
        try:
            if url.path == "/":
                self._send(200, "Demo app. Try /health, /users, /login?username=..&password=..\n",
                           "text/plain")
            elif url.path == "/health":
                self._send(200, mod.health())
            elif url.path == "/users":
                self._send(200, mod.list_users())
            elif url.path == "/login":
                role = mod.login(params.get("username", ""), params.get("password", ""))
                self._send(200 if role else 401, {"role": role})
            else:
                self._send(404, {"error": "not found"})
        except Exception:               # debug-mode behaviour: leak the traceback (intentional)
            self._send(500, traceback.format_exc(), "text/plain")

    def log_message(self, fmt, *args):  # one short line per request
        sys.stderr.write("  %s %s\n" % (self.command, self.path))


def make_server(host="127.0.0.1", port=5000, app_module=None, allow_remote=False):
    """Build (but do not start) the server. `app_module` lets tests serve a fixed copy of app.py."""
    require_loopback(host, allow_remote)
    mod = app_module or default_app
    mod.DB_PATH = os.path.join(tempfile.mkdtemp(prefix="janus-demo-"), "demo.db")   # throw-away DB
    mod.init_db()
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.app_module = mod
    return httpd


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args()
    httpd = make_server(args.host, args.port, allow_remote=args.allow_remote)
    print(f"Demo app (VULNERABLE ON PURPOSE) on http://{args.host}:{httpd.server_port}  - Ctrl+C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
