import json
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from analyzers.software.dast import DastError, dast_to_evidence, http_request, run_dast
from analyzers.software.fuzzing import fuzz_to_evidence, run_fuzz
from evidence.scope import AuthorizedScope, ScopeError
from evidence.store import EvidenceStore


class VulnerableApp(BaseHTTPRequestHandler):
    """Deliberately weak local app used only as a test target."""
    server_version = "VulnApp/1.2"

    def log_message(self, *args):
        pass

    def _params(self, body=b""):
        query = urllib.parse.urlparse(self.path).query
        params = urllib.parse.parse_qs(query)
        params.update(urllib.parse.parse_qs(body.decode("utf-8", "replace")))
        return {k: v[0] for k, v in params.items()}

    def _reply(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, body=b""):
        path = urllib.parse.urlparse(self.path).path
        p = self._params(body)
        if path == "/":
            self._reply(200, "hello", [("X-Powered-By", "PHP/5.6"),
                                       ("Set-Cookie", "session=abc")])
        elif path == "/search":
            self._reply(200, f"<p>{p.get('q', '')}</p>")
        elif path == "/item":
            if "'" in p.get("id", ""):
                self._reply(500, "sqlite3.OperationalError: unrecognized token")
            else:
                self._reply(200, "item")
        elif path == "/crash":
            if len(p.get("x", "")) > 1000:
                self._reply(500, "Traceback (most recent call last): boom")
            else:
                self._reply(200, "ok")
        elif path == "/broken":
            self._reply(500, "always failing")
        elif path == "/redir":
            self._reply(302, "", [("Location", "http://evil.example/")])
        else:
            self._reply(404, "nope")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self._handle(self.rfile.read(length))


@pytest.fixture(scope="module")
def app():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableApp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def scope():
    return AuthorizedScope(["127.0.0.1"])


ENDPOINTS = {"/": ["q"], "/search": ["q"], "/item": ["id"]}


def checks(raw):
    return {(o["check"], o["endpoint"]) for o in json.loads(raw)["observations"]}


# ---------------------------------------------------------------- DAST ----

def test_dast_finds_expected_weaknesses(app, scope):
    found = checks(run_dast(app, scope, endpoints=ENDPOINTS))
    for expected in [
        ("missing_csp", "/"), ("missing_x_content_type_options", "/"),
        ("missing_clickjacking_protection", "/"), ("server_version_disclosure", "/"),
        ("technology_disclosure", "/"), ("insecure_cookie_flags", "/"),
        ("reflected_input_unescaped", "/search"), ("sql_error_message", "/item"),
    ]:
        assert expected in found, expected
    assert ("reflected_input_unescaped", "/") not in found     # "/" does not reflect


def test_dast_refuses_out_of_scope_before_any_request(scope):
    with pytest.raises(ScopeError):
        run_dast("http://10.9.9.9:8080", scope)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://127.0.0.1/",
                                 "http://user:pw@127.0.0.1/"])
def test_dast_rejects_bad_urls(url, scope):
    with pytest.raises(DastError):
        run_dast(url, scope)


def test_dast_unreachable_target_is_explicit(scope):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    with pytest.raises(DastError):
        run_dast(f"http://127.0.0.1:{port}", scope, timeout=2)


def test_redirects_are_not_followed(app):
    result = http_request(app + "/redir")
    assert result["status"] == 302 and result["error"] is None


def test_dast_evidence_mapping(app, scope):
    raw = run_dast(app, scope, endpoints=ENDPOINTS)
    evidence, errors = dast_to_evidence(raw, "CASE-1", "demo-app", raw_ref="cases/CASE-1/raw/d.json")
    assert errors == [] and evidence
    assert all(e.source == "dast" and e.finding_type == "dast_finding"
               and e.target == "demo-app" and e.raw_ref for e in evidence)
    sqli = next(e for e in evidence if e.evidence_data["check"] == "sql_error_message")
    assert sqli.severity == "high" and sqli.evidence_data["param"] == "id"
    again, _ = dast_to_evidence(raw, "CASE-1", "demo-app")
    assert [e.evidence_id for e in evidence] == [e.evidence_id for e in again]


def test_dast_budget_limit_is_reported(app, scope):
    raw = run_dast(app, scope, endpoints=ENDPOINTS, max_requests=3)
    evidence, _ = dast_to_evidence(raw, "C", "t")
    assert any(e.finding_type == "scan_error" and "budget" in e.description for e in evidence)


def test_dast_malformed_input_explicit():
    with pytest.raises(DastError):
        dast_to_evidence("nope", "C", "t")
    with pytest.raises(DastError):
        dast_to_evidence("{}", "C", "t")


# ------------------------------------------------------------- fuzzing ----

FUZZ_ENDPOINTS = {"/crash": ["x"], "/item": ["id"], "/broken": ["q"], "/": ["q"]}


def test_fuzzer_finds_crashes_and_skips_always_failing_endpoint(app, scope):
    data = json.loads(run_fuzz(app, scope, endpoints=FUZZ_ENDPOINTS))
    crashes = {(c["endpoint"], c["method"], c["payload_name"], c["kind"]) for c in data["crashes"]}
    assert ("/crash", "GET", "long_string", "server_error") in crashes
    assert ("/crash", "POST", "long_string", "server_error") in crashes
    assert ("/item", "GET", "sql_quote", "server_error") in crashes
    assert not any(c["endpoint"] in ("/broken", "/") for c in data["crashes"])
    assert any("/broken" in e and "benign input" in e for e in data["errors"])


def test_fuzz_evidence_mapping_and_stable_ids(app, scope):
    raw = run_fuzz(app, scope, endpoints=FUZZ_ENDPOINTS)
    evidence, errors = fuzz_to_evidence(raw, "CASE-1", "demo-app", raw_ref="r")
    assert errors == []
    crashes = [e for e in evidence if e.finding_type == "fuzz_crash"]
    assert crashes and all(e.source == "fuzzer" and e.target == "demo-app" for e in crashes)
    assert all(e.evidence_data["kind"] for e in crashes)
    again, _ = fuzz_to_evidence(raw, "CASE-1", "demo-app")
    assert [e.evidence_id for e in evidence] == [e.evidence_id for e in again]


def test_fuzz_budget_and_scope(app, scope):
    raw = run_fuzz(app, scope, endpoints={"/crash": ["x"]}, max_requests=5)
    assert "request budget" in " ".join(json.loads(raw)["errors"])
    with pytest.raises(ScopeError):
        run_fuzz("http://10.9.9.9:8080", scope)


def test_fuzz_malformed_input_explicit():
    with pytest.raises(DastError):
        fuzz_to_evidence("nope", "C", "t")
    with pytest.raises(DastError):
        fuzz_to_evidence("{}", "C", "t")


def test_dynamic_evidence_shares_store_with_other_tools(app, scope, tmp_path):
    store = EvidenceStore(str(tmp_path))
    dast, _ = dast_to_evidence(run_dast(app, scope, endpoints=ENDPOINTS), "CASE-1", "demo-app")
    fuzz, _ = fuzz_to_evidence(run_fuzz(app, scope, endpoints=FUZZ_ENDPOINTS), "CASE-1", "demo-app")
    store.add_many(dast + fuzz)
    kinds = {e.finding_type for e in store.list("CASE-1", target="demo-app")}
    assert {"dast_finding", "fuzz_crash"} <= kinds