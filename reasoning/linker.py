"""
Route-to-code linking: tie web findings (located by URL) to code findings (file:line).

A DAST or fuzzing finding at "http://host:5000/login?username" is linked to a code
finding only when ALL of these hold:
  * the target's route map says /login is implemented by function `login` in app.py
  * the code finding's line lies inside that function
  * the web finding is a plausible SYMPTOM of that kind of code flaw (LINKS below)
Anything else stays separate. In particular, header findings such as a missing CSP are
never linked, since a code fix would not resolve them.

A linked finding is not fixed on its own. It becomes extra evidence for the code finding
(helping judge exploitability) and, after a verified fix, is reported as "likely addressed,
re-scan to confirm", because no dynamic re-scan has actually been run.
"""

import ast
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from evidence.models import VALID_SEVERITIES
from reasoning.assets import AssetMap
from reasoning.models import Finding, FindingContext
from reasoning.source import FileSourceProvider

_SYMPTOMS = {"stack_trace_disclosure", "server_error", "stack_trace", "CWE-209"}
LINKS = {   # code-finding class -> web-finding labels that can be symptoms of it
    "CWE-89": {"sql_error_message", "CWE-89"} | _SYMPTOMS,
    "CWE-79": {"reflected_input_unescaped", "CWE-79"},
    "CWE-95": set(_SYMPTOMS),
    "CWE-22": set(_SYMPTOMS),
}
_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)


def symptom_labels(dyn: Finding) -> set:
    """Every label a scanner gave this web finding: our class, its check/kind name, its CWE ids.
    Matching on all of them keeps linking correct whichever one a scanner chooses to emit."""
    labels = {dyn.vuln_class}
    for data in dyn.details.values():
        for key in ("check", "kind"):
            if isinstance(data.get(key), str):
                labels.add(data[key])
        for cwe in data.get("cwe") or []:
            m = _CWE.search(str(cwe))
            if m:
                labels.add(m.group(0).upper())
    return labels


def route_of(location: Optional[str]) -> Optional[str]:
    """'http://127.0.0.1:5000/login?username' -> '/login'; None if not a URL/path."""
    if not location:
        return None
    if location.startswith("/"):
        return urlparse(location).path or "/"
    parsed = urlparse(location)
    return (parsed.path or "/") if parsed.scheme in ("http", "https") else None


def function_span(source_text: str, name: str) -> Optional[Tuple[int, int]]:
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node.lineno, node.end_lineno
    return None


def _rank(f: Finding):
    return (VALID_SEVERITIES.index(f.severity), f.confidence)


def link_findings(findings: List[Finding], assets: AssetMap,
                  source: FileSourceProvider) -> Tuple[Dict[str, List[Finding]], Dict[str, str]]:
    """Returns (linked findings per primary id, {linked id: primary id})."""
    links: Dict[str, List[Finding]] = {}
    linked_to: Dict[str, str] = {}
    for dyn in findings:
        route = route_of(dyn.location)
        if route is None or dyn.source_file_and_line()[0] is not None:
            continue                                   # not a web finding
        spec = assets.routes_for(dyn.target).get(route)
        if not spec or not spec.get("function"):
            continue                                   # no precise mapping: do not guess
        text = source.read(spec["file"])
        span = function_span(text, spec["function"]) if text else None
        if span is None:
            continue
        candidates = []
        for code in findings:
            path, line = code.source_file_and_line()
            if (code.target == dyn.target and path == spec["file"] and line is not None
                    and span[0] <= line <= span[1] and symptom_labels(dyn) & LINKS.get(code.vuln_class, set())):
                candidates.append(code)
        if candidates:
            primary = max(candidates, key=_rank)
            links.setdefault(primary.finding_id, []).append(dyn)
            linked_to[dyn.finding_id] = primary.finding_id
    return links, linked_to


def attach_related(ctx: FindingContext, linked: List[Finding]) -> None:
    """Give the model the linked dynamic observations, and let it cite their evidence."""
    for f in linked:
        ctx.related_findings.append({
            "finding_id": f.finding_id, "vuln_class": f.vuln_class, "sources": f.sources,
            "severity": f.severity, "location": f.location, "evidence_ids": f.evidence_ids,
            "details": f.details})
        ctx.evidence_ids.extend(i for i in f.evidence_ids if i not in ctx.evidence_ids)
