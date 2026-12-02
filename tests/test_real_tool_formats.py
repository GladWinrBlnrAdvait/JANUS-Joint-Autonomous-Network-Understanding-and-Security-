"""Regression tests for shapes seen in REAL pip-audit / Semgrep output."""
import json
import subprocess

import pytest

import analyzers.software.dependencies as deps
from analyzers.software.dependencies import (
    DependencyScanError, dependency_to_evidence, run_pip_audit,
)
from analyzers.software.semgrep_adapter import semgrep_to_evidence
from evidence.normalizer import extract_cwes
from evidence.store import EvidenceStore

# Real pip-audit output lists the same advisory twice, with slightly different text.
PIP_AUDIT_DUPLICATES = json.dumps({"dependencies": [{
    "name": "flask", "version": "0.5", "vulns": [
        {"id": "PYSEC-2018-66", "fix_versions": ["0.12.3"],
         "aliases": ["CVE-2018-1000656", "GHSA-562c-5r94-xh97"],
         "description": "Flask contains a CWE-20: Improper Input Validation vulnerability."},
        {"id": "PYSEC-2019-179", "fix_versions": ["1.0"],
         "aliases": ["GHSA-5wv5-4vpf-pj6m", "CVE-2019-1010083"],
         "description": "Flask before 1.0 is affected by: unexpected memory usage."},
        {"id": "PYSEC-2018-66", "fix_versions": ["0.12.3"],
         "aliases": ["GHSA-562c-5r94-xh97", "CVE-2018-1000656"],
         "description": "Flask contains a CWE-20 Improper Input Validation vulnerability."},
    ]}], "fixes": []})


def test_duplicate_advisories_become_one_evidence_item(tmp_path):
    ev = dependency_to_evidence(PIP_AUDIT_DUPLICATES, "CASE-1", "demo-app")
    assert len(ev) == 2
    assert len({e.evidence_id for e in ev}) == 2
    store = EvidenceStore(str(tmp_path))
    store.add_many(ev)
    assert all(len(store.history("CASE-1", e.evidence_id)) == 1 for e in ev)  # no false contradictions


def test_cwe_taken_from_advisory_text_only_when_present():
    ev = {e.evidence_data["vulnerability_id"]: e for e in
          dependency_to_evidence(PIP_AUDIT_DUPLICATES, "CASE-1", "demo-app")}
    assert ev["PYSEC-2018-66"].evidence_data["cwe"] == ["CWE-20"]
    assert "cwe" not in ev["PYSEC-2019-179"].evidence_data


def test_extract_cwes_shapes():
    assert extract_cwes("CWE-78: OS Command Injection") == ["CWE-78"]
    assert extract_cwes(["CWE-95: Eval Injection", "cwe-95", "CWE-20"]) == ["CWE-95", "CWE-20"]
    assert extract_cwes(None, "no ids here") == []


def semgrep_json(cwe):
    meta = {} if cwe is None else {"cwe": cwe}
    return json.dumps({"version": "1.187.0", "errors": [], "results": [{
        "check_id": "r1", "path": "a.py", "start": {"line": 3}, "end": {"line": 3},
        "extra": {"message": "m", "severity": "WARNING", "metadata": meta}}]})


@pytest.mark.parametrize("cwe, expected", [
    ("CWE-78: OS Command Injection", ["CWE-78"]),          # string form
    (["CWE-95: Eval Injection"], ["CWE-95"]),               # list form
])
def test_semgrep_cwe_is_always_a_clean_list(cwe, expected):
    ev, _ = semgrep_to_evidence(semgrep_json(cwe), "C", "app")
    assert ev[0].evidence_data["cwe"] == expected


def test_semgrep_without_cwe_omits_the_key():
    ev, _ = semgrep_to_evidence(semgrep_json(None), "C", "app")
    assert "cwe" not in ev[0].evidence_data
    assert ev[0].confidence == 0.6          # missing confidence defaults to "medium"


class FakeCompleted:
    def __init__(self, stdout, returncode=1, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def test_pip_audit_default_is_pinned_only_and_accepts_exit_code_1(monkeypatch, tmp_path):
    seen = {}
    req = tmp_path / "requirements.txt"
    req.write_text("flask==0.5\n")
    monkeypatch.setattr(deps.shutil, "which", lambda name: "/usr/bin/pip-audit")

    def fake_run(command, **kwargs):
        seen["command"] = command
        return FakeCompleted(PIP_AUDIT_DUPLICATES, returncode=1)   # 1 = vulnerabilities found
    monkeypatch.setattr(deps.subprocess, "run", fake_run)

    assert run_pip_audit(str(req)) == PIP_AUDIT_DUPLICATES
    assert "--no-deps" in seen["command"] and "--disable-pip" in seen["command"]
    run_pip_audit(str(req), resolve=True)
    assert "--no-deps" not in seen["command"]


def test_pip_audit_failure_without_json_is_explicit(monkeypatch, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("flask\n")
    monkeypatch.setattr(deps.shutil, "which", lambda name: "/usr/bin/pip-audit")
    monkeypatch.setattr(deps.subprocess, "run",
                        lambda *a, **k: FakeCompleted("", 1, "requirement is not pinned"))
    with pytest.raises(DependencyScanError, match="not pinned"):
        run_pip_audit(str(req))