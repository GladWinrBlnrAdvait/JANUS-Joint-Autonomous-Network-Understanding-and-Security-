import json

from evidence.models import Evidence
from reasoning.assets import AssetMap
from reasoning.context import build_context
from reasoning.correlator import combine_confidence, correlate, vuln_class_of


def _ev(eid, source="semgrep", category="software", target="app", ftype="sast_finding",
        severity="high", conf=0.8, location="app.py:42", data=None, status="new"):
    return Evidence(evidence_id=eid, source=source, category=category, target=target,
                    finding_type=ftype, severity=severity, confidence=conf, location=location,
                    evidence_data=data if data is not None else {"cwe": ["CWE-89: SQL Injection"]},
                    status=status, case_id="C")


def _bundle(*evs):
    targets = {}
    for e in evs:
        targets.setdefault(e.target, []).append(e.to_dict())
    return {"case_id": "C", "targets": targets}


def test_vuln_class_prefers_cwe_then_rule():
    assert vuln_class_of(_ev("E1")) == "CWE-89"
    assert vuln_class_of(_ev("E2", data={"rule_id": "py.rule"})) == "py.rule"


def test_same_issue_from_two_tools_merges_and_raises_confidence():
    f = correlate(_bundle(_ev("E1", conf=0.7), _ev("E2", source="dast", ftype="dast_finding", conf=0.6)))
    assert len(f) == 1
    assert f[0].evidence_ids == ["E1", "E2"] and f[0].sources == ["dast", "semgrep"]
    assert f[0].confidence == combine_confidence({"a": 0.7, "b": 0.6}) == 0.88


def test_repeats_from_one_tool_do_not_inflate_confidence():
    assert combine_confidence({"semgrep": 0.8}) == 0.8


def test_network_info_rejected_and_remediated_are_not_findings():
    ev = [_ev("N1", category="network", ftype="open_service", severity="info", data={"port": 80}),
          _ev("R1", status="rejected"), _ev("R2", status="remediated", location="b.py:1")]
    assert correlate(_bundle(*ev)) == []


def test_different_locations_stay_separate():
    assert len(correlate(_bundle(_ev("E1"), _ev("E2", location="app.py:99")))) == 2


def _net(port=80):
    return [_ev("N1", category="network", target="10.0.0.5", ftype="open_service", severity="info",
                data={"port": port, "protocol": "tcp", "state": "open", "service": "http"}),
            _ev("H1", category="host", target="10.0.0.5", ftype="collection_failed", severity="info",
                data={"operation": "listening_sockets", "error": "ss not found"})]


def test_context_reachable_and_gaps_are_explicit():
    b = _bundle(_ev("E1"), *_net())
    f = correlate(b)[0]
    ctx = build_context(f, b, AssetMap({"app": {"host": "10.0.0.5", "port": 80}}))
    assert ctx.exposure == "reachable_from_scanner"
    assert ctx.open_services[0]["port"] == 80
    assert any("listening_sockets" in g and "H1" in g for g in ctx.data_gaps)
    assert {"N1", "H1"} <= set(ctx.evidence_ids)


def test_context_port_not_open_is_not_observed():
    b = _bundle(_ev("E1"), *_net(port=22))
    ctx = build_context(correlate(b)[0], b, AssetMap({"app": {"host": "10.0.0.5", "port": 80}}))
    assert ctx.exposure == "not_observed"


def test_unmapped_target_is_unknown_never_guessed():
    b = _bundle(_ev("E1"), *_net())
    ctx = build_context(correlate(b)[0], b, AssetMap({}))
    assert ctx.exposure == "unknown" and ctx.host is None
    assert "no asset mapping" in ctx.data_gaps[0]


# ---------------- evidence from the DAST / fuzzing / dependency scanners ----------------

DAST = json.dumps({"base_url": "http://127.0.0.1:5000", "errors": ["POST probes were skipped"],
                   "observations": [
    {"check": "sql_injection", "endpoint": "/search", "param": "q", "severity": "high",
     "confidence": 0.8, "description": "SQL error after quote", "data": {"payload": "'", "status": 500}},
    {"check": "stack_trace", "endpoint": "/search", "param": "q", "severity": "medium",
     "confidence": 0.7, "description": "Stack trace exposed", "data": {"status": 500}}]})
FUZZ = json.dumps({"base_url": "http://127.0.0.1:5000", "errors": [],
                   "crashes": [{"kind": "stack_trace", "method": "GET", "endpoint": "/search",
                                "param": "q", "payload_name": "long_string"}]})
PIP = json.dumps({"dependencies": [{"name": "flask", "version": "0.5", "vulns": [
    {"id": "PYSEC-1", "fix_versions": ["1.0"], "aliases": ["CVE-1"], "description": "DoS"},
    {"id": "PYSEC-2", "fix_versions": ["1.0.1"], "aliases": [], "description": "XSS"}]}]})


def _scanner_bundle():
    from analyzers.software.dast import dast_to_evidence
    from analyzers.software.dependencies import dependency_to_evidence
    from analyzers.software.fuzzing import fuzz_to_evidence
    evs = (dast_to_evidence(DAST, "C", "app")[0] + fuzz_to_evidence(FUZZ, "C", "app")[0]
           + dependency_to_evidence(PIP, "C", "app"))
    return _bundle(*evs)


def test_different_dast_checks_at_one_url_stay_separate_findings():
    classes = sorted(f.vuln_class for f in correlate(_scanner_bundle()))
    assert "sql_injection" in classes and "stack_trace" in classes


def test_dast_and_fuzzer_agreeing_on_the_same_issue_merge_and_corroborate():
    f = next(x for x in correlate(_scanner_bundle()) if x.vuln_class == "stack_trace")
    assert f.sources == ["dast", "fuzzer"] and len(f.evidence_ids) == 2
    assert f.confidence > 0.9                       # two independent tools agree


def test_dependency_advisories_for_one_package_become_one_finding_with_every_fix_version():
    f = next(x for x in correlate(_scanner_bundle()) if x.vuln_class == "dependency_finding")
    assert f.location == "flask==0.5" and len(f.evidence_ids) == 2
    fixes = sorted(v for d in f.details.values() for v in d["fix_versions"])
    assert fixes == ["1.0", "1.0.1"]                # the model gets what it needs to pick an upgrade


def test_scanner_details_reach_the_prompt_but_are_bounded():
    from reasoning.correlator import _trim
    f = next(x for x in correlate(_scanner_bundle()) if x.vuln_class == "sql_injection")
    assert list(f.details.values())[0]["payload"] == "'"
    assert len(_trim("x" * 5000)) < 400 and len(_trim(list(range(100)))) == 10


def test_scanner_limitations_become_explicit_data_gaps():
    b = _scanner_bundle()
    f = next(x for x in correlate(b) if x.vuln_class == "sql_injection")
    ctx = build_context(f, b, AssetMap({}))
    assert any("POST probes were skipped" in g for g in ctx.data_gaps)
    assert any(i.startswith("DAST-") for i in ctx.evidence_ids)       # citable by the model


def test_dast_and_fuzzer_merge_even_when_they_name_the_same_flaw_differently():
    """Real names: DAST says stack_trace_disclosure, the fuzzer says stack_trace (and tags CWE-209)."""
    from analyzers.software.dast import dast_to_evidence
    from analyzers.software.fuzzing import fuzz_to_evidence
    dast = json.dumps({"base_url": "http://127.0.0.1:5000", "errors": [], "observations": [
        {"check": "stack_trace_disclosure", "endpoint": "/login", "param": "username", "severity": "medium",
         "confidence": 0.7, "description": "Traceback shown", "data": {}}]})
    fuzz = json.dumps({"base_url": "http://127.0.0.1:5000", "errors": [], "crashes": [
        {"kind": "stack_trace", "method": "GET", "endpoint": "/login", "param": "username", "payload_name": "q",
         "cwe": ["CWE-209"]}]})
    evs = dast_to_evidence(dast, "C", "app")[0] + fuzz_to_evidence(fuzz, "C", "app")[0]
    findings = correlate(_bundle(*evs))
    assert len(findings) == 1 and findings[0].sources == ["dast", "fuzzer"]
    assert findings[0].vuln_class in ("stack_trace", "stack_trace_disclosure")      # readable name, not a bare CWE
