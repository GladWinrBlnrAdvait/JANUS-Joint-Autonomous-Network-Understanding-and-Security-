"""Route-to-code linking: web findings tie to code findings only when it is justified."""

import json
import shutil
from pathlib import Path

import pytest

from analyzers.network.nmap_analyzer import nmap_xml_to_evidence
from analyzers.software.dast import dast_to_evidence
from analyzers.software.fuzzing import fuzz_to_evidence
from analyzers.software.semgrep_adapter import semgrep_to_evidence
from controlled_execution import ControlledExecutor
from evidence.bundle import export_case_bundle
from evidence.scope import AuthorizedScope
from evidence.store import EvidenceStore
from reasoning.assets import AssetMap
from reasoning.linker import function_span, link_findings, route_of
from reasoning.models import Finding
from reasoning.pipeline import run_case
from reasoning.report import build_report_html
from reasoning.source import FileSourceProvider
from reasoning.stub import OfflineStubLLM
from reasoning.validation_plan import ValidationPlan
import tests.test_reasoning_pipeline as base

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo-app"
ASSETS = AssetMap.load(str(ROOT / "config" / "assets.json"))
SRC = FileSourceProvider(str(DEMO))


def _f(fid, cls, loc, sev="high", conf=0.8, target="demo-app", src=("semgrep",)):
    return Finding(finding_id=fid, case_id="C", title=fid, vuln_class=cls, target=target, severity=sev,
                   confidence=conf, evidence_ids=[fid + "-ev"], sources=list(src), location=loc)


URL = "http://127.0.0.1:5000"


@pytest.mark.parametrize("loc,route", [
    (f"{URL}/login?username", "/login"), (f"{URL}/", "/"), ("/users?x", "/users"),
    ("app.py:42", None), (None, None)])
def test_route_of(loc, route):
    assert route_of(loc) == route


def test_function_span_and_url_is_never_mistaken_for_file_and_line():
    start, end = function_span((DEMO / "app.py").read_text(encoding="utf-8"), "login")
    assert start < 42 < end
    assert function_span("def f(:", "f") is None
    assert _f("a", "x", "http://127.0.0.1:5000").source_file_and_line() == (None, None)   # port is not a line


SAST = _f("SAST", "CWE-89", "app.py:42")


def test_symptom_in_the_same_function_links():
    dyn = _f("D1", "sql_error_message", f"{URL}/login?username", src=("dast",))
    links, linked_to = link_findings([SAST, dyn], ASSETS, SRC)
    assert linked_to == {"D1": "SAST"} and [x.finding_id for x in links["SAST"]] == ["D1"]


def test_things_a_code_fix_cannot_resolve_are_never_linked():
    cases = [_f("H", "missing_csp", f"{URL}/login?x", src=("dast",)),                       # header finding
             _f("E", "sql_error_message", f"{URL}/users?x", src=("dast",)),                 # other function
             _f("U", "sql_error_message", f"{URL}/unmapped?x", src=("dast",)),              # route not mapped
             _f("O", "sql_error_message", f"{URL}/login?x", src=("dast",), target="other")]  # other target
    assert link_findings([SAST] + cases, ASSETS, SRC) == ({}, {})


def test_no_precise_mapping_means_no_guessing():
    file_only = AssetMap({"demo-app": {"routes": {"/login": "app.py"}}})
    dyn = _f("D1", "sql_error_message", f"{URL}/login?x", src=("dast",))
    assert link_findings([SAST, dyn], file_only, SRC) == ({}, {})


def test_incompatible_code_flaw_class_is_not_linked():
    xss = _f("X", "CWE-79", "app.py:42")
    dyn = _f("D1", "sql_error_message", f"{URL}/login?x", src=("dast",))
    assert link_findings([xss, dyn], ASSETS, SRC) == ({}, {})


def test_links_to_the_most_severe_compatible_code_finding():
    low = _f("LOW", "CWE-89", "app.py:41", sev="low")
    dyn = _f("D1", "stack_trace_disclosure", f"{URL}/login?x", src=("dast",))
    _, linked_to = link_findings([low, SAST, dyn], ASSETS, SRC)
    assert linked_to["D1"] == "SAST"


# ---------------- through the whole pipeline with the real scanners' evidence ----------------

DAST = json.dumps({"base_url": URL, "errors": [], "observations": [
    {"check": "sql_error_message", "endpoint": "/login", "param": "username", "severity": "high",
     "confidence": 0.8, "description": "SQL error after quote", "data": {"status": 500}},
    {"check": "stack_trace_disclosure", "endpoint": "/login", "param": "username", "severity": "medium",
     "confidence": 0.7, "description": "Traceback shown", "data": {"status": 500}},
    {"check": "missing_csp", "endpoint": "/login", "param": None, "severity": "low",
     "confidence": 0.6, "description": "No CSP header", "data": {}}]})
FUZZ = json.dumps({"base_url": URL, "errors": [], "crashes": [
    {"kind": "server_error", "method": "GET", "endpoint": "/login", "param": "password",
     "payload_name": "quote"}]})


def _bundle(tmp_path):
    store = EvidenceStore(str(tmp_path / "data"))
    store.add_many(nmap_xml_to_evidence(base.NMAP, "CASE-L"))
    store.add_many(semgrep_to_evidence(base.SEMGREP, "CASE-L", "demo-app")[0])
    store.add_many(dast_to_evidence(DAST, "CASE-L", "demo-app")[0])
    store.add_many(fuzz_to_evidence(FUZZ, "CASE-L", "demo-app")[0])
    return export_case_bundle(store, "CASE-L")


def _records(out):
    return json.loads((Path(out["out_dir"]) / "analysis.json").read_text())["records"]


def test_one_verified_fix_covers_its_web_symptoms_and_leaves_headers_alone(tmp_path):
    ws = tmp_path / "ws"
    shutil.copytree(DEMO, ws)
    plan = ValidationPlan.load(str(DEMO / "validation.json"))
    ex = ControlledExecutor(str(ws), str(tmp_path / "snap"), AuthorizedScope(["192.168.56.0/24"]),
                            plan.allowed_commands())
    out = run_case(_bundle(tmp_path), OfflineStubLLM(), str(ROOT / "config" / "assets.json"),
                   str(ws), ex, plan)
    assert out["outcomes"] == {"accepted": 1, "addressed_pending_rescan": 3, "needs_human": 1}

    recs = _records(out)
    primary = next(r for r in recs if r["outcome"] == "accepted")
    assert len(primary["linked"]) == 3
    related_ids = {i for r in primary["context"]["related_findings"] for i in r["evidence_ids"]}
    cited = {i for c in primary["assessment"]["rationale"] for i in c["evidence_ids"]}
    assert related_ids & cited                                   # the model used the web evidence
    header = next(r for r in recs if r["finding"]["vuln_class"] == "missing_csp")
    assert header["outcome"] == "needs_human" and "linked_to" not in header

    log = (Path(out["out_dir"]) / "decisions.jsonl").read_text().splitlines()
    reasoned = [json.loads(x)["finding_id"] for x in log if json.loads(x)["stage"] == "reason"]
    assert set(reasoned).isdisjoint({r["finding"]["finding_id"] for r in recs if r.get("linked_to")})


def test_without_a_verified_fix_linked_findings_stay_unresolved(tmp_path):
    out = run_case(_bundle(tmp_path), OfflineStubLLM(), str(ROOT / "config" / "assets.json"), str(DEMO))
    assert out["outcomes"].get("linked_unresolved") == 3 and "addressed_pending_rescan" not in out["outcomes"]


def test_report_nests_linked_findings_inside_their_card(tmp_path):
    out = run_case(_bundle(tmp_path), OfflineStubLLM(), str(ROOT / "config" / "assets.json"), str(DEMO))
    html = Path(out["report"]).read_text(encoding="utf-8")
    assert "Also observed by dynamic testing" in html and "sql_error_message" in html
    assert html.count('<div class="card">') == 2          # the code finding + the header finding, not 5


def test_each_gap_claim_cites_evidence_of_the_matching_kind(tmp_path):
    from evidence.models import Evidence
    dast = json.dumps({"base_url": URL, "errors": ["POST probes were skipped"], "observations": []})
    store = EvidenceStore(str(tmp_path / "data"))
    store.add_many(nmap_xml_to_evidence(base.NMAP, "CASE-G"))
    store.add_many(semgrep_to_evidence(base.SEMGREP, "CASE-G", "demo-app")[0])
    store.add_many(dast_to_evidence(dast, "CASE-G", "demo-app")[0])
    store.add_many([Evidence(evidence_id="HOST-0a1b2c3d4e5f", source="linux_collector", category="host",
                             target="192.168.56.10", finding_type="collection_failed", severity="info",
                             confidence=1.0, case_id="CASE-G",
                             evidence_data={"operation": "listening_sockets", "error": "ss not found"})])
    out = run_case(export_case_bundle(store, "CASE-G"), OfflineStubLLM(),
                   str(ROOT / "config" / "assets.json"), str(DEMO))
    claims = {c["claim"]: c["evidence_ids"] for c in _records(out)[0]["assessment"]["rationale"]}
    host = next(v for k, v in claims.items() if "Host firewall" in k)
    scan = next(v for k, v in claims.items() if "some probes could not complete" in k)
    assert host == ["HOST-0a1b2c3d4e5f"] and scan[0].startswith("DAST-")


# ---------------- scanners may label findings by name, by CWE, or both ----------------

def _web(fid, cls, details):
    f = _f(fid, cls, f"{URL}/login?username", src=("dast",))
    f.details = details
    return f


@pytest.mark.parametrize("cls,details", [
    ("sql_error_message", {}),                                        # by name
    ("CWE-89", {"E1": {"check": "sql_error_message"}}),               # by CWE, name kept in details
    ("CWE-209", {"E1": {"kind": "stack_trace", "cwe": ["CWE-209"]}}),  # fuzzer's stack-trace crash
    ("something_else", {"E1": {"cwe": ["CWE-89: SQL Injection"]}}),   # CWE only in evidence_data
])
def test_links_whichever_label_the_scanner_uses(cls, details):
    _, linked_to = link_findings([SAST, _web("W", cls, details)], ASSETS, SRC)
    assert linked_to == {"W": "SAST"}


def test_a_header_finding_is_still_never_linked_even_with_a_cwe():
    hdr = _web("H", "missing_csp", {"E1": {"check": "missing_csp", "cwe": ["CWE-693"]}})
    assert link_findings([SAST, hdr], ASSETS, SRC) == ({}, {})


def test_rescan_never_reports_resolved_just_because_labels_differ(tmp_path):
    """The re-scan must use the correlator's own classification, or a label mismatch would hide a live flaw."""
    from analyzers.software.fuzzing import fuzz_to_evidence
    from dashboard.tasks import _web_key
    from reasoning.correlator import vuln_class_of
    crash = json.dumps({"base_url": URL, "errors": [], "crashes": [
        {"kind": "stack_trace", "method": "GET", "endpoint": "/login", "param": "username", "payload_name": "q"}]})
    ev = fuzz_to_evidence(crash, "C", "demo-app")[0][0]
    original = {_web_key(vuln_class_of(ev), ev.location)}              # first scan
    again = {_web_key(vuln_class_of(ev), ev.location.replace(":5000", ":6123"))}   # same flaw, new port
    assert original == again                                           # still present is recognised as present


# ---------------- dast.py: known-good values for endpoints that reject arbitrary text ----------------

def test_split_param():
    from analyzers.software.dast import split_param
    assert split_param("q") == ("q", "test")
    assert split_param("expr=2") == ("expr", "2")
    assert split_param("expr=") == ("expr", "test")


def test_dast_sends_the_known_good_value_and_reports_only_the_parameter_name():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse
    from analyzers.software.dast import run_dast

    seen = []

    class Calc(BaseHTTPRequestHandler):                 # rejects anything that is not a number
        def do_GET(self):                               # noqa: N802
            value = parse_qs(urlparse(self.path).query).get("expr", [""])[0]
            seen.append(value)
            ok = value.isdigit()
            body = b"ok" if ok else b"Traceback (most recent call last): bad number"
            self.send_response(200 if ok else 400)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Calc)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        raw = json.loads(run_dast(f"http://127.0.0.1:{httpd.server_port}", AuthorizedScope(["127.0.0.1"]),
                                  endpoints={"/calc": ["expr=2"]}))
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert "2" in seen                                                  # the baseline used the good value
    params = {o["param"] for o in raw["observations"] if o["param"]}
    assert params <= {"expr"} and "expr=2" not in json.dumps(raw["observations"])
