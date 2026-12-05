"""
The fixed actions the dashboard can run. The page chooses only from booleans/enums; targets,
paths and commands are decided here, so the page cannot point JANUS at anything else.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import traceback
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from analyzers.network.nmap_analyzer import nmap_xml_to_evidence
from analyzers.software.dast import dast_to_evidence, run_dast
from analyzers.software.dependencies import dependency_to_evidence
from analyzers.software.fuzzing import fuzz_to_evidence, run_fuzz
from analyzers.software.semgrep_adapter import semgrep_to_evidence
from controlled_execution import ControlledExecutor
from dashboard.state import RunState
from evidence.bundle import export_case_bundle
from evidence.scope import AuthorizedScope
from evidence.store import EvidenceStore
from reasoning.correlator import vuln_class_of
from reasoning.pipeline import run_case
from reasoning.report import write_report
from reasoning.validation_plan import ValidationPlan
from target_agent.linux_collector import collect_host_evidence

CASE = "CASE-DASH"
ENDPOINTS = {"/login": ["username", "password"]}
LAB_NETWORK = "192.168.56.0/24"          # the lab's authorized network (matches config/assets.json)
LAB_HOST = "192.168.56.10"
APP_NAME = "demo-app"

DEMO_STEPS = [("evidence", "Collect evidence"), ("correlate", "Correlate & link"),
              ("reason", "Reason about each finding"), ("fix", "Propose a fix"),
              ("validate", "Test before & after"), ("report", "Write report")]
BENCH_STEPS = [("bench", "Run every sample app"), ("metrics", "Compute metrics")]
RESCAN_STEPS = [("restart", "Restart the app with the fixed code"), ("scan", "Re-run DAST and fuzzing"),
                ("compare", "Compare with the first scan")]


class Config:
    def __init__(self, repo_root: Path, data_root: Path):
        self.repo = Path(repo_root).resolve()
        self.data = Path(data_root).resolve()
        self.assets = str(self.repo / "config" / "assets.json")
        self.samples = self.repo / "samples"
        self.demo_app = self.samples / "demo-app"
        self.workspace = self.data / "workspace"
        self.case_dir = self.data / "cases" / CASE


MARKER = ".janus-dashboard"


def clear_data(cfg: "Config") -> None:
    """Delete the dashboard's own data folder, and only if the dashboard created it."""
    if not cfg.data.exists():
        return
    if not (cfg.data / MARKER).exists() and any(cfg.data.iterdir()):
        raise RuntimeError(f"refusing to delete {cfg.data}: it was not created by the dashboard")
    shutil.rmtree(cfg.data)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RunningDemoApp:
    """Runs a demo-app folder's server.py on this computer only, for the length of a `with` block."""

    def __init__(self, folder: Path):
        self.folder, self.port, self.proc = Path(folder), _free_port(), None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        self.proc = subprocess.Popen([sys.executable, str(self.folder / "server.py"), "--port", str(self.port)],
                                     cwd=str(self.folder), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("the demo web app exited immediately")
            try:
                urllib.request.urlopen(self.url + "/health", timeout=1).read()
                return self
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("the demo web app did not start in time")

    def __exit__(self, *exc):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _make_llm(model: str):
    if model == "anthropic":
        from reasoning.llm import AnthropicClient
        return AnthropicClient()
    from reasoning.stub import OfflineStubLLM
    return OfflineStubLLM()


def llm_available() -> Dict[str, bool]:
    return {"stub": True, "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY"))}


# ------------------------------------------------------------------ demo run
def _collect_evidence(cfg: Config, state: RunState, live: bool) -> str:
    import demo as recorded                      # the recorded sample scans (read-only import)

    clear_data(cfg)
    cfg.data.mkdir(parents=True, exist_ok=True)
    (cfg.data / MARKER).write_text("created by the JANUS dashboard; safe to delete\n", encoding="utf-8")
    store = EvidenceStore(str(cfg.data))
    ref = store.save_raw(CASE, "nmap", LAB_HOST, recorded.SAMPLE_NMAP, "xml")
    store.add_many(nmap_xml_to_evidence(recorded.SAMPLE_NMAP, CASE, raw_ref=ref))
    state.say("Network scan (Nmap): recorded sample data")
    ref = store.save_raw(CASE, "semgrep", APP_NAME, recorded.SAMPLE_SEMGREP, "json")
    store.add_many(semgrep_to_evidence(recorded.SAMPLE_SEMGREP, CASE, APP_NAME, raw_ref=ref)[0])
    state.say("Code scan (Semgrep): recorded sample data")
    ref = store.save_raw(CASE, "pip-audit", APP_NAME, recorded.SAMPLE_PIP_AUDIT, "json")
    store.add_many(dependency_to_evidence(recorded.SAMPLE_PIP_AUDIT, CASE, APP_NAME, raw_ref=ref))
    state.say("Dependency scan (pip-audit): recorded sample data")

    if live:
        state.say("Starting the vulnerable demo web app on this computer (127.0.0.1 only)...")
        with RunningDemoApp(cfg.demo_app) as app:
            scope = AuthorizedScope(["127.0.0.1"])
            raw = run_dast(app.url, scope, endpoints=ENDPOINTS)
            ref = store.save_raw(CASE, "dast", APP_NAME, raw, "json")
            dast, _ = dast_to_evidence(raw, CASE, APP_NAME, raw_ref=ref)
            store.add_many(dast)
            state.say(f"Dynamic testing (DAST): LIVE scan of the demo app, {len(dast)} observations")
            raw = run_fuzz(app.url, scope, endpoints=ENDPOINTS)
            ref = store.save_raw(CASE, "fuzzer", APP_NAME, raw, "json")
            fuzz, _ = fuzz_to_evidence(raw, CASE, APP_NAME, raw_ref=ref)
            store.add_many(fuzz)
            state.say(f"Fuzzing: LIVE run against the demo app, {len(fuzz)} crashes")
    store.add_many(collect_host_evidence(CASE, LAB_HOST, store=store))
    state.say("Host data: collected (items the host cannot provide are recorded as unknown)")
    return export_case_bundle(store, CASE)


def _progress_for(state: RunState, execute: bool):
    counts = {"n": 0, "reasoned": 0, "proposed": 0, "done": 0}

    def on(event: str, **d: Any) -> None:
        if event == "correlated":
            counts["n"] = len(d["primaries"])
            state.step("evidence", "done")
            state.step("correlate", "done", f"{d['total']} findings, {d['linked']} web findings linked")
            state.step("reason", "active", f"0/{counts['n']}")
            for p in d["primaries"]:
                state.finding(p["id"], title=p["title"], severity=p["severity"], vuln_class=p["vuln_class"],
                              location=p["location"], sources=p["sources"], stage="waiting", linked=len(p["linked"]))
            state.say(f"Correlated into {counts['n']} findings to analyse; {d['linked']} web findings tied to code")
        elif event == "finding":
            fid, stage = d["id"], d["stage"]
            state.finding(fid, stage=stage)
            if stage == "reasoned":
                counts["reasoned"] += 1
                state.finding(fid, verdict=d["verdict"], risk=d["risk"])
                state.step("reason", "done" if counts["reasoned"] == counts["n"] else "active",
                           f"{counts['reasoned']}/{counts['n']}")
                state.step("fix", "active", f"{counts['proposed']}/{counts['n']}")
            elif stage == "proposed":
                counts["proposed"] += 1
                state.finding(fid, fix=d["status"])
                state.step("fix", "done" if counts["proposed"] == counts["n"] else "active",
                           f"{counts['proposed']}/{counts['n']}")
                if execute and d["status"] == "proposed":
                    state.step("validate", "active")
            elif stage == "baselined":
                state.finding(fid, before=d["checks"])
                state.say("Checks on the UNFIXED code: " + ", ".join(
                    f"{c['name']} {'PASS' if c['passed'] else 'FAIL'}" for c in d["checks"]))
            elif stage == "attempt":
                state.finding(fid, after=d["checks"], decision=d["decision"], attempt=d["attempt"])
                state.say(f"Fix applied in the safe copy, attempt {d['attempt']}: {d['decision']}"
                          + (" (rolled back)" if d.get("rolled_back") else ""))
            elif stage == "done":
                counts["done"] += 1
                state.finding(fid, outcome=d["outcome"])
                if counts["done"] == counts["n"] and execute:
                    state.step("validate", "done")
        elif event == "report":
            state.step("fix", "done")
            if not execute:
                state.step("validate", "skipped", "not requested")
            else:
                state.step("validate", "done")
            state.step("report", "active")
    return on


def run_demo(cfg: Config, state: RunState, options: Dict[str, Any]) -> None:
    live, execute, model = options["live"], options["execute"], options["model"]
    try:
        state.labels = {
            "model": "Offline rule-based stub (not real AI)" if model == "stub" else "Claude (real model)",
            "scan": "Recorded sample scans" + (" + LIVE dynamic scan of the demo app" if live else ""),
        }
        llm = _make_llm(model)
        state.step("evidence", "active")
        bundle = _collect_evidence(cfg, state, live)
        executor = plan = None
        source = str(cfg.demo_app)
        if execute:
            shutil.copytree(cfg.demo_app, cfg.workspace, ignore=shutil.ignore_patterns("__pycache__"))
            plan = ValidationPlan.load(str(cfg.demo_app / "validation.json"))
            executor = ControlledExecutor(str(cfg.workspace), str(cfg.data / "snapshots"),
                                          AuthorizedScope([LAB_NETWORK]), plan.allowed_commands(),
                                          restart_command=plan.restart_argv())
            source = str(cfg.workspace)
            state.say("Safe copy of the app created; fixes are applied there, never to the original")
        summary = run_case(bundle, llm, cfg.assets, source, executor, plan,
                           progress=_progress_for(state, execute))
        state.step("report", "done")
        state.result_ready = True
        recs = json.loads((cfg.case_dir / "reasoning" / "analysis.json").read_text(encoding="utf-8"))["records"]
        state.can_rescan = bool(live and execute and any(r.get("outcome") == "accepted" for r in recs))
        state.say("Done: " + ", ".join(f"{v} {k}" for k, v in summary["outcomes"].items()))
        state.finish()
    except Exception as exc:                                    # shown to the user, details in the log
        state.say("ERROR: " + "".join(traceback.format_exception_only(type(exc), exc)).strip())
        state.fail(f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------ re-scan of the fixed app
def _web_key(vuln_class: str, location: Optional[str]):
    u = urlparse(location or "")
    return (vuln_class, u.path, u.query)


def run_rescan(cfg: Config, state: RunState) -> None:
    try:
        analysis_path = cfg.case_dir / "reasoning" / "analysis.json"
        analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
        state.step("restart", "active")
        state.say("Restarting the demo app from the FIXED copy...")
        with RunningDemoApp(cfg.workspace) as app:
            state.step("restart", "done")
            state.step("scan", "active")
            scope = AuthorizedScope(["127.0.0.1"])
            dast, _ = dast_to_evidence(run_dast(app.url, scope, endpoints=ENDPOINTS), CASE, APP_NAME)
            fuzz, _ = fuzz_to_evidence(run_fuzz(app.url, scope, endpoints=ENDPOINTS), CASE, APP_NAME)
            state.step("scan", "done", f"{len(dast)} DAST + {len(fuzz)} fuzz items")
        # same classification as the correlator, so old and new labels can never disagree
        now = {_web_key(vuln_class_of(e), e.location)
               for e in dast + fuzz if e.finding_type in ("dast_finding", "fuzz_crash")}
        state.step("compare", "active")
        gone = still = 0
        for rec in analysis["records"]:
            if rec.get("linked_to") is None:
                continue
            f = rec["finding"]
            present = _web_key(f["vuln_class"], f["location"]) in now
            rec["outcome"] = "still_present" if present else "confirmed_resolved"
            gone, still = gone + (not present), still + present
        analysis["rescan"] = {"resolved": gone, "still_present": still}
        analysis_path.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
        write_report(str(cfg.case_dir / "reasoning"), str(cfg.case_dir / "bundle.json"))
        state.rescan = {"resolved": gone, "still_present": still}
        state.step("compare", "done", f"{gone} resolved, {still} still present")
        state.say(f"Re-scan of the fixed app: {gone} web findings gone, {still} still present")
        state.can_rescan = False
        state.finish()
    except Exception as exc:
        state.say("ERROR: " + str(exc))
        state.fail(f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------ benchmark
def run_benchmark(cfg: Config, state: RunState, options: Dict[str, Any]) -> None:
    import benchmark
    try:
        state.labels = {"model": "Offline rule-based stub (not real AI)" if options["model"] == "stub"
                        else "Claude (real model)", "scan": "Recorded sample scans (one per app)"}
        llm = _make_llm(options["model"])
        state.step("bench", "active")
        rows = []
        samples = sorted(p for p in cfg.samples.iterdir() if (p / "case.json").exists())
        for i, sample in enumerate(samples, 1):
            state.say(f"Running {sample.name} ({i}/{len(samples)})...")
            rows.append(benchmark.run_sample(sample, llm, cfg.data / "benchmark", cfg.assets, LAB_NETWORK))
            state.step("bench", "active", f"{i}/{len(samples)}")
            state.benchmark = {"rows": list(rows), "aggregate": None}
        state.step("bench", "done")
        state.step("metrics", "active")
        agg = benchmark.aggregate(rows)
        state.benchmark = {"rows": rows, "aggregate": agg}
        state.step("metrics", "done")
        state.say(f"Benchmark done: {agg['accepted']} of {agg['samples']} fixed and proven")
        state.finish()
    except Exception as exc:
        state.say("ERROR: " + str(exc))
        state.fail(f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------ results for the page
def condensed_result(cfg: Config) -> Optional[Dict[str, Any]]:
    path = cfg.case_dir / "reasoning" / "analysis.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    by_id = {r["finding"]["finding_id"]: r for r in data["records"]}

    def checks(lst):
        return [{"name": c["name"], "passed": c["passed"]} for c in (lst or [])]

    out = []
    for r in data["records"]:
        if r.get("linked_to"):
            continue
        f, a, p = r["finding"], r.get("assessment") or {}, r.get("package") or {}
        attempts = [x for x in r.get("attempts", []) if "checks" in x]
        out.append({
            "id": f["finding_id"], "title": f["title"], "severity": f["severity"], "sources": f["sources"],
            "location": f["location"], "outcome": r.get("outcome"), "error": r.get("error"),
            "verdict": a.get("verdict"), "risk": a.get("risk"), "root_cause": a.get("root_cause"),
            "exploitability": a.get("exploitability"),
            "rationale": [{"claim": c["claim"], "evidence_ids": c["evidence_ids"]} for c in a.get("rationale", [])],
            "diff": next((c["diff"] for c in p.get("changes", []) if c.get("diff")), None),
            "before": checks((r.get("baseline") or {}).get("checks")),
            "after": checks(attempts[-1]["checks"]) if attempts else [],
            "attempts": len(attempts),
            "linked": [{"type": by_id[i]["finding"]["vuln_class"], "sources": by_id[i]["finding"]["sources"],
                        "location": by_id[i]["finding"]["location"], "outcome": by_id[i].get("outcome")}
                       for i in r.get("linked", []) if i in by_id],
        })
    return {"findings": out, "rescan": data.get("rescan"), "total": len(data["records"])}
