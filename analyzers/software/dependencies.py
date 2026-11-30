"""
Dependency (software composition) adapter: pip-audit JSON -> JANUS Evidence.
Run with:  pip-audit -f json -r requirements.txt
"""

import json
import shutil
import subprocess
from pathlib import Path
from typing import List

from evidence.models import Evidence, make_evidence_id


class DependencyScanError(Exception):
    pass


def run_pip_audit(requirements_file: str, timeout: int = 600) -> str:
    """Run pip-audit on a requirements file and return its JSON output."""
    if not Path(requirements_file).is_file():
        raise DependencyScanError(f"Requirements file not found: {requirements_file}")
    exe = shutil.which("pip-audit")
    if exe is None:
        raise DependencyScanError("pip-audit is not installed (pip install pip-audit)")
    try:
        result = subprocess.run(
            [exe, "-f", "json", "--progress-spinner", "off", "-r", requirements_file],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DependencyScanError(f"pip-audit timed out after {timeout}s") from exc
    # exit code 1 means "vulnerabilities found"; anything higher is a real failure
    if result.returncode > 1:
        raise DependencyScanError(
            f"pip-audit failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


def dependency_to_evidence(json_text: str, case_id: str, target: str,
                           raw_ref: str = None) -> List[Evidence]:
    """
    One Evidence item per (package, advisory). pip-audit reports no severity,
    so severity is set to 'medium' and flagged as assumed in evidence_data;
    confidence reflects an exact version match against an advisory database
    (it says nothing about whether the vulnerable code is reachable).
    Packages pip-audit could not check become explicit 'scan_error' evidence.
    """
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise DependencyScanError(f"Malformed pip-audit JSON: {exc}") from exc

    # newer pip-audit: {"dependencies": [...]}; older: a bare list
    dependencies = data.get("dependencies") if isinstance(data, dict) else data
    if not isinstance(dependencies, list):
        raise DependencyScanError("Not pip-audit JSON output (no dependency list)")

    evidence: List[Evidence] = []
    for dep in dependencies:
        name = dep.get("name", "unknown")
        version = dep.get("version", "unknown")
        if "skip_reason" in dep:
            evidence.append(Evidence(
                evidence_id=make_evidence_id("PIPAUDIT", case_id, target, name, "skipped"),
                source="pip-audit", category="software", target=target,
                finding_type="scan_error", severity="info", confidence=1.0,
                description=f"{name} was not checked: {dep['skip_reason']}",
                location=name, evidence_data=dict(dep), case_id=case_id, raw_ref=raw_ref,
            ))
            continue
        for vuln in dep.get("vulns", []) or []:
            vuln_id = vuln.get("id", "unknown-advisory")
            evidence.append(Evidence(
                evidence_id=make_evidence_id("PIPAUDIT", case_id, target, name, vuln_id),
                source="pip-audit", category="software", target=target,
                finding_type="dependency_finding", severity="medium", confidence=0.9,
                description=f"{name} {version} has known vulnerability {vuln_id}",
                location=f"{name}=={version}",
                evidence_data={
                    "package": name, "installed_version": version,
                    "vulnerability_id": vuln_id,
                    "aliases": vuln.get("aliases", []),
                    "fix_versions": vuln.get("fix_versions", []),
                    "description": vuln.get("description"),
                    "severity_assumed": True,
                },
                case_id=case_id, raw_ref=raw_ref,
            ))
    return evidence