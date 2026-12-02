"""
Dependency (software composition) adapter: pip-audit JSON -> JANUS Evidence.
Run with:  pip-audit -f json -r requirements.txt
"""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from evidence.models import Evidence, make_evidence_id
from evidence.normalizer import extract_cwes


class DependencyScanError(Exception):
    pass


def run_pip_audit(requirements_file: str, timeout: int = 600, resolve: bool = False) -> str:
    """
    Run pip-audit on a requirements file and return its JSON output.

    By default pip-audit only checks the exact versions listed (--no-deps
    --disable-pip): nothing is installed, so no vulnerable package's code is
    ever run, but every requirement must be pinned (name==version). Use
    resolve=True for unpinned files; pip-audit then resolves and installs the
    dependencies into a temporary environment.
    """
    if not Path(requirements_file).is_file():
        raise DependencyScanError(f"Requirements file not found: {requirements_file}")
    exe = shutil.which("pip-audit")
    if exe is None:
        raise DependencyScanError("pip-audit is not installed (pip install pip-audit)")
    command = [exe, "-f", "json", "--progress-spinner", "off"]
    if not resolve:
        command += ["--no-deps", "--disable-pip"]
    command += ["-r", requirements_file]
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise DependencyScanError(f"pip-audit timed out after {timeout}s") from exc
    # Exit code 1 means "vulnerabilities found", but it is also used for errors,
    # so success is decided by whether valid JSON came back.
    try:
        json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        hint = "" if resolve else (
            " (pinned mode needs every requirement as name==version; "
            "use resolve=True / --resolve-deps for unpinned files)")
        raise DependencyScanError(
            f"pip-audit failed ({result.returncode}): {result.stderr.strip()[:500]}{hint}")
    return result.stdout


def _merge_advisories(vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    pip-audit can list the same advisory more than once for a package (seen on
    real output). Merge by advisory ID so one advisory is one Evidence item.
    """
    merged: Dict[str, Dict[str, Any]] = {}
    for vuln in vulns:
        vuln_id = vuln.get("id", "unknown-advisory")
        entry = merged.setdefault(vuln_id, {
            "id": vuln_id, "aliases": [], "fix_versions": [],
            "description": vuln.get("description"),
        })
        for key in ("aliases", "fix_versions"):
            for value in vuln.get(key, []) or []:
                if value not in entry[key]:
                    entry[key].append(value)
    return list(merged.values())


def dependency_to_evidence(json_text: str, case_id: str, target: str,
                           raw_ref: str = None) -> List[Evidence]:
    """
    One Evidence item per (package, advisory). pip-audit reports no severity,
    so severity is set to 'medium' and flagged as assumed in evidence_data;
    confidence reflects an exact version match against an advisory database
    (it says nothing about whether the vulnerable code is reachable).
    evidence_data["cwe"] lists CWE IDs mentioned in the advisory text, when any.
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
        for vuln in _merge_advisories(dep.get("vulns", []) or []):
            evidence_data = {
                "package": name, "installed_version": version,
                "vulnerability_id": vuln["id"],
                "aliases": vuln["aliases"],
                "fix_versions": vuln["fix_versions"],
                "description": vuln["description"],
                "severity_assumed": True,
            }
            cwes = extract_cwes(vuln["description"])
            if cwes:
                evidence_data["cwe"] = cwes
            evidence.append(Evidence(
                evidence_id=make_evidence_id("PIPAUDIT", case_id, target, name, vuln["id"]),
                source="pip-audit", category="software", target=target,
                finding_type="dependency_finding", severity="medium", confidence=0.9,
                description=f"{name} {version} has known vulnerability {vuln['id']}",
                location=f"{name}=={version}",
                evidence_data=evidence_data, case_id=case_id, raw_ref=raw_ref,
            ))
    return evidence