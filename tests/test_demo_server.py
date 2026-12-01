"""The demo web app, and Advait's real DAST + fuzzer run against it before and after the fix."""

import importlib.util
import json
import threading
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from analyzers.software.dast import dast_to_evidence, run_dast
from analyzers.software.fuzzing import fuzz_to_evidence, run_fuzz
from evidence.scope import AuthorizedScope
from reasoning.stub import _fix_sql

DEMO = Path(__file__).resolve().parent.parent / "samples" / "demo-app"
_spec = importlib.util.spec_from_file_location("demo_server", DEMO / "server.py")
server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(server)

ENDPOINTS = {"/login": ["username", "password"]}
SCOPE = AuthorizedScope(["127.0.0.1"])


def _fixed_module():
    old = (DEMO / "app.py").read_text(encoding="utf-8").split("\n")
    mod = types.ModuleType("app_fixed")
    exec("\n".join(_fix_sql(old)), mod.__dict__)
    return mod


class Running:
    def __init__(self, app_module=None):
        self.httpd = server.make_server(port=0, app_module=app_module)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.url + path, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def vulnerable():
    s = Running()
    yield s
    s.close()


@pytest.fixture
def fixed():
    s = Running(_fixed_module())
    yield s
    s.close()


def test_normal_endpoints_work(vulnerable):
    assert vulnerable.get("/health") == (200, '{"status": "ok"}')
    assert vulnerable.get("/login?username=admin&password=change-me") == (200, '{"role": "admin"}')
    assert vulnerable.get("/login?username=admin&password=wrong")[0] == 401
    assert json.loads(vulnerable.get("/users")[1]) == [["admin", "admin"]]
    assert vulnerable.get("/nope")[0] == 404


def test_it_is_vulnerable_on_purpose(vulnerable):
    status, body = vulnerable.get("/login?username=admin&password=%27+OR+%271%27%3D%271")
    assert (status, json.loads(body)) == (200, {"role": "admin"})            # injection logs in
    status, body = vulnerable.get("/login?username=%27")
    assert status == 500 and "Traceback" in body and "sqlite3" in body        # leaks the traceback


def test_the_fixed_copy_blocks_injection_and_still_works(fixed):
    assert fixed.get("/login?username=admin&password=%27+OR+%271%27%3D%271")[0] == 401
    assert fixed.get("/login?username=%27")[0] == 401                          # no error, no leak
    assert fixed.get("/login?username=admin&password=change-me") == (200, '{"role": "admin"}')


def test_refuses_to_listen_beyond_this_computer():
    server.require_loopback("127.0.0.1")
    server.require_loopback("localhost")
    with pytest.raises(SystemExit, match="vulnerable on purpose"):
        server.require_loopback("0.0.0.0")
    server.require_loopback("0.0.0.0", allow_remote=True)


def _dast_checks(app):
    ev, errors = dast_to_evidence(run_dast(app.url, SCOPE, endpoints=ENDPOINTS), "C", "demo-app")
    assert errors == []
    return {e.evidence_data["check"] for e in ev if e.finding_type == "dast_finding"}


def _fuzz_kinds(app):
    ev, errors = fuzz_to_evidence(run_fuzz(app.url, SCOPE, endpoints=ENDPOINTS), "C", "demo-app")
    assert errors == []
    return {e.evidence_data["kind"] for e in ev if e.finding_type == "fuzz_crash"}


def test_dast_finds_the_sql_error_and_leak_before_the_fix_and_not_after(vulnerable, fixed):
    before, after = _dast_checks(vulnerable), _dast_checks(fixed)
    assert {"sql_error_message", "stack_trace_disclosure"} <= before
    assert not {"sql_error_message", "stack_trace_disclosure"} & after


def test_fuzzer_crashes_the_app_before_the_fix_and_not_after(vulnerable, fixed):
    assert "server_error" in _fuzz_kinds(vulnerable)
    assert not {"server_error", "stack_trace"} & _fuzz_kinds(fixed)
