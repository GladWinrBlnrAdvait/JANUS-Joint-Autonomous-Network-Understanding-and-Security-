"""
End-to-end driver: case bundle -> reasoning records + remediation packages.

Output (next to the bundle, under <case>/reasoning/):
  remediation_packages.json   final package per finding (after validation if an executor is given)
  analysis.json               findings, context, assessments, packages, errors
  decisions.jsonl             append-only audit log of every LLM exchange
  report.html                 human-readable report (open in a browser)
"""

import json
from pathlib import Path
from typing import Any, Dict, List

from reasoning.assets import AssetMap
from reasoning.closed_loop import validate_and_refine
from reasoning.context import build_context
from reasoning.correlator import correlate
from reasoning.decisionlog import DecisionLog
from reasoning.linker import attach_related, link_findings
from reasoning.llm import LLMClient, ReasoningError
from reasoning.progress import emit
from reasoning.reasoner import CyberReasoner
from reasoning.report import write_report
from reasoning.remediation import RemediationEngine
from reasoning.source import FileSourceProvider
from reasoning.validation_plan import ValidationPlan


def run_case(bundle_path: str, llm: LLMClient, assets_path: str = "config/assets.json",
             source_root: str = None, executor=None,
             plan: ValidationPlan = None, progress=None) -> Dict[str, Any]:
    """With `executor` (controlled_execution.ControlledExecutor) and `plan`, each proposed
    package is also executed, independently validated and refined (closed loop).
    `source_root` must then be the executor's workspace.
    `progress(event, **data)` is an optional observer (used by the dashboard)."""
    bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    out_dir = Path(bundle_path).parent / "reasoning"
    out_dir.mkdir(parents=True, exist_ok=True)
    log = DecisionLog(out_dir / "decisions.jsonl")
    assets, source = AssetMap.load(assets_path), FileSourceProvider(source_root)
    reasoner = CyberReasoner(llm, log, source)
    engine = RemediationEngine(llm, log, source)

    records: List[Dict[str, Any]] = []
    findings = correlate(bundle)
    links, linked_to = link_findings(findings, assets, source)
    by_id = {}
    emit(progress, "correlated", total=len(findings), linked=len(linked_to),
         primaries=[{"id": f.finding_id, "title": f.title, "severity": f.severity,
                     "vuln_class": f.vuln_class, "location": f.location, "sources": f.sources,
                     "linked": [x.finding_id for x in links.get(f.finding_id, [])]}
                    for f in findings if f.finding_id not in linked_to],
         linked_items=[{"id": f.finding_id, "linked_to": linked_to[f.finding_id], "title": f.title,
                        "vuln_class": f.vuln_class, "location": f.location}
                       for f in findings if f.finding_id in linked_to])
    for finding in findings:
        if finding.finding_id in linked_to:           # handled together with its code finding
            rec = {"finding": finding.to_dict(), "context": None, "assessment": None,
                   "package": None, "outcome": "linked_unresolved", "error": None,
                   "linked_to": linked_to[finding.finding_id]}
            records.append(rec)
            by_id[finding.finding_id] = rec
            continue
        rec: Dict[str, Any] = {"finding": finding.to_dict(), "context": None,
                               "assessment": None, "package": None, "outcome": None,
                               "error": None, "linked": [f.finding_id for f in links.get(finding.finding_id, [])]}
        by_id[finding.finding_id] = rec
        try:
            emit(progress, "finding", id=finding.finding_id, stage="reasoning")
            ctx = build_context(finding, bundle, assets)
            attach_related(ctx, links.get(finding.finding_id, []))
            rec["context"] = ctx.to_dict()
            assessment = reasoner.assess(finding, ctx)
            rec["assessment"] = assessment.to_dict()
            emit(progress, "finding", id=finding.finding_id, stage="reasoned",
                 verdict=assessment.verdict, risk=assessment.risk)
            if assessment.verdict != "likely_false_positive":
                pkg = engine.propose(finding, ctx, assessment)
                rec["outcome"] = pkg.status
                emit(progress, "finding", id=finding.finding_id, stage="proposed", status=pkg.status)
                if executor is not None:
                    loop = validate_and_refine(finding, ctx, assessment, pkg, engine, executor,
                                               plan or ValidationPlan(), source, log, progress)
                    pkg, rec["outcome"], rec["attempts"] = (loop["package"], loop["outcome"],
                                                            loop["attempts"])
                    rec["baseline"] = loop["baseline"]
                rec["package"] = pkg.to_dict()
        except ReasoningError as exc:               # explicit failure, never silent
            rec["error"] = str(exc)
        records.append(rec)
        emit(progress, "finding", id=finding.finding_id, stage="done",
             outcome=rec["outcome"] or ("error" if rec["error"] else "no_fix"))

    for rec in records:                               # a verified fix likely resolves its web symptoms
        if rec["outcome"] == "accepted":
            for linked_id in rec.get("linked", []):
                by_id[linked_id]["outcome"] = "addressed_pending_rescan"

    packages = [r["package"] for r in records if r["package"]]
    (out_dir / "remediation_packages.json").write_text(
        json.dumps({"case_id": bundle["case_id"], "packages": packages}, indent=2),
        encoding="utf-8")
    (out_dir / "analysis.json").write_text(
        json.dumps({"case_id": bundle["case_id"], "records": records}, indent=2),
        encoding="utf-8")
    emit(progress, "report")
    report = write_report(str(out_dir), bundle_path)
    outcomes: Dict[str, int] = {}
    for r in records:
        if r.get("outcome"):
            outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
    return {"case_id": bundle["case_id"], "findings": len(records), "packages": len(packages),
            "errors": sum(1 for r in records if r["error"]), "outcomes": outcomes,
            "out_dir": str(out_dir), "report": report}
