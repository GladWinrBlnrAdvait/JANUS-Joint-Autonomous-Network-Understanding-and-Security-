import json
import threading
import urllib.parse
from http.server import ThreadingHTTPServer

import pytest

from analyzers.software.dast import dast_to_evidence, http_request, run_dast
from analyzers.software.fuzzing import fuzz_to_evidence, run_fuzz
from evidence.scope import AuthorizedScope
from tools import serve_demo_app
from tools.serve_demo_app import endpoints_argument, load_functions, make_handler

SAMPLE = '''
import sqlite3
from os import path as imported_name


def lookup(name: str):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users(name text)")
    return str(db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


def greet(name: str):
    return "<p>Hello " + name + "</p>"


def add(a: int, b: int = 1):
    return a + b


def explode(x: str):
    if len(x) > 1000:
        raise RuntimeError("boom")
    return "ok"


def picky(expr: str):
    return eval(expr)


def _private():
    return "hidden"
'''


@pytest.fixture(scope="module")
def functions(tmp_path_factory):
    folder = tmp_path_factory.mktemp("samples") / "demo-app"     # hyphenated, like the real one
    folder.mkdir()
    (folder / "app.py").write_text(SAMPLE)
    return load_functions(str(folder))


@pytest.fixture(scope="module")
def base(functions):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(functions))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_only_public_local_functions_are_exposed(functions):
    assert set(functions) == {"lookup", "greet", "add", "explode", "picky"}


def test_endpoints_argument_is_ready_for_demo_py(functions):
    arg = endpoints_argument(functions)
    assert "/add:a|b" in arg and "/lookup:name" in arg and "_private" not in arg


def test_types_missing_params_and_unknown_paths(base):
    ok = http_request(f"{base}/add?a=2&b=3")
    assert ok["status"] == 200 and ok["body"] == "5"
    assert http_request(f"{base}/add?a=oops")["status"] == 400      # bad conversion
    assert http_request(f"{base}/add")["status"] == 400            # missing argument
    assert http_request(f"{base}/nothing")["status"] == 404
    assert http_request(f"{base}/")["status"] == 200


def test_exception_in_app_code_is_a_500_with_traceback(base):
    r = http_request(f"{base}/explode?x=" + "A" * 2000)
    assert r["status"] == 500 and "RuntimeError" in r["body"]
    r = http_request(f"{base}/lookup?" + urllib.parse.urlencode({"name": "'"}))
    assert r["status"] == 500 and "sqlite3" in r["body"]


def test_post_form_is_supported(base):
    r = http_request(f"{base}/greet", "POST", form={"name": "Ada"})
    assert r["status"] == 200 and "Hello Ada" in r["body"]


def test_refuses_non_loopback_host(monkeypatch):
    monkeypatch.setattr("sys.argv", ["serve", "--path", ".", "--host", "0.0.0.0"])
    with pytest.raises(SystemExit):
        serve_demo_app.main()


def test_dast_and_fuzzing_work_against_plain_functions(base, functions):
    scope = AuthorizedScope(["127.0.0.1"])
    endpoints = {"/lookup": ["name"], "/greet": ["name"], "/add": ["a"], "/explode": ["x"]}

    dast, _ = dast_to_evidence(run_dast(base, scope, endpoints=endpoints), "CASE-1", "demo-app")
    by_check = {(e.evidence_data["check"], e.evidence_data["endpoint"]): e for e in dast}
    assert ("sql_error_message", "/lookup") in by_check
    assert ("reflected_input_unescaped", "/greet") in by_check
    assert all("cwe" not in e.evidence_data for e in dast)   # dynamic findings are classified by check name
    assert all(e.finding_type in ("dast_finding", "scan_error") and e.source == "dast" for e in dast)

    fuzz, _ = fuzz_to_evidence(run_fuzz(base, scope, endpoints=endpoints), "CASE-1", "demo-app")
    crashes = [e for e in fuzz if e.finding_type == "fuzz_crash"]
    assert any(e.evidence_data["endpoint"] == "/explode" and e.evidence_data["payload_name"] == "long_string"
               for e in crashes)
    assert any(e.evidence_data["endpoint"] == "/lookup" and e.evidence_data["payload_name"] == "sql_quote"
               for e in crashes)
    assert not any(e.evidence_data["endpoint"] == "/add" for e in crashes)   # 400s are not crashes
    assert all(e.source == "fuzzer" and e.target == "demo-app" for e in crashes)


def test_baseline_value_lets_picky_endpoints_be_tested(base):
    """An endpoint that only accepts valid input is skipped with the default
    baseline 'test' but tested when a good value is given as param=value."""
    scope = AuthorizedScope(["127.0.0.1"])
    skipped = json.loads(run_fuzz(base, scope, endpoints={"/picky": ["expr"]}, methods=("GET",)))
    assert skipped["crashes"] == [] and any("benign input" in e for e in skipped["errors"])
    tested = json.loads(run_fuzz(base, scope, endpoints={"/picky": ["expr=2"]}, methods=("GET",)))
    assert tested["errors"] == [] and any(c["param"] == "expr" for c in tested["crashes"])