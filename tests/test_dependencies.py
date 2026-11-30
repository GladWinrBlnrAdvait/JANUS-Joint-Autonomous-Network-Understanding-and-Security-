import json
import pytest
from analyzers.software.dependencies import (
    DependencyScanError, dependency_to_evidence, run_pip_audit,
)
from analyzers.network.network_config import build_network_context_from_xml
from tests.test_nmap_xml import SAMPLE as NMAP_XML

SAMPLE = json.dumps({"dependencies": [
    {"name": "flask", "version": "0.5", "vulns": [
        {"id": "PYSEC-2019-179", "fix_versions": ["1.0"],
         "aliases": ["CVE-2018-1000656"], "description": "DoS via crafted JSON"}]},
    {"name": "requests", "version": "2.32.0", "vulns": []},
    {"name": "internal-lib", "version": "1.0",
     "skip_reason": "Dependency not found on PyPI"},
], "fixes": []})


def test_vulnerable_dependency_becomes_evidence():
    ev = dependency_to_evidence(SAMPLE, "CASE-1", "demo-app", raw_ref="cases/CASE-1/raw/p.json")
    findings = [e for e in ev if e.finding_type == "dependency_finding"]
    assert len(findings) == 1
    f = findings[0]
    assert f.source == "pip-audit" and f.target == "demo-app" and f.location == "flask==0.5"
    assert f.evidence_data["aliases"] == ["CVE-2018-1000656"]
    assert f.evidence_data["fix_versions"] == ["1.0"]
    assert f.evidence_data["severity_assumed"] is True and f.raw_ref


def test_skipped_package_is_explicit_and_clean_package_is_silent():
    ev = dependency_to_evidence(SAMPLE, "CASE-1", "demo-app")
    assert [e.finding_type for e in ev].count("scan_error") == 1
    assert not any("requests" in e.description for e in ev)


def test_old_list_format_supported():
    old = json.dumps(json.loads(SAMPLE)["dependencies"])
    assert len(dependency_to_evidence(old, "C", "t")) == 2


def test_ids_stable():
    a = [e.evidence_id for e in dependency_to_evidence(SAMPLE, "C1", "t")]
    assert a == [e.evidence_id for e in dependency_to_evidence(SAMPLE, "C1", "t")]


def test_malformed_input_explicit():
    with pytest.raises(DependencyScanError):
        dependency_to_evidence("nope", "C", "t")
    with pytest.raises(DependencyScanError):
        dependency_to_evidence('{"x": 1}', "C", "t")
    with pytest.raises(DependencyScanError):
        run_pip_audit("does-not-exist.txt")


def test_network_context_from_xml():
    ctx = build_network_context_from_xml(NMAP_XML, "192.168.56.10")
    assert ctx.host_up and ctx.open_ports == [22, 80] and ctx.services == ["ssh", "http"]