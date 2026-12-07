# JANUS
### Joint Autonomous Network Understanding & Security

AI-assisted cyber reasoning system for unified software and network security evidence, contextual remediation, and independent validation.

JANUS is a developing AI-assisted cybersecurity research project focused on combining software and network security evidence, reasoning about security findings, and validating remediation in a controlled environment.

## Core Concept

**Evidence → Context → Reasoning → Remediation → Independent Validation**

JANUS aims to correlate evidence from multiple security-analysis sources into a common representation. Its proposed workflow includes contextual analysis, controlled remediation, and independent checks to determine whether a fix improves security while preserving required system behaviour.

## Current Development Status

The current prototype implements the **Security Analysis & Evidence Layer**:

| Module | Purpose |
|---|---|
| `evidence/models.py` | Common `Evidence` model: IDs, case ID, source, tool version, severity (how bad) kept separate from confidence (how sure), status, raw-output reference. Validates input. |
| `evidence/normalizer.py` | Translates tool vocabularies (labels, CVSS scores, confidence words) into JANUS values. Bad records are reported, never silently dropped. |
| `evidence/store.py` | File-based, append-only store organized by case. Raw output preserved with SHA-256 hashes. Contradictory observations kept as revisions. |
| `evidence/scope.py` | Authorized-target allow-list checked before active operations. |
| `evidence/bundle.py` | Per-case JSON hand-off for downstream layers: evidence by target, contradictions, failures, raw-artifact integrity. |
| `analyzers/network/nmap_analyzer.py` | Runs Nmap (XML output), parses hosts, ports and services into Evidence. Legacy text parser retained. |
| `analyzers/network/network_config.py` | Builds a network context (host state, open ports, services) from Nmap output, including an XML-based builder. |
| `analyzers/software/semgrep_adapter.py` (`sast.py`) | SAST: converts Semgrep JSON into Evidence (`sast_finding`). |
| `analyzers/software/dependencies.py` | Dependency analysis: converts pip-audit JSON into Evidence (`dependency_finding`). |
| `analyzers/software/dast.py` | DAST: bounded, scope-checked HTTP probes of a running app (security headers, banners, cookie flags, input reflection, SQL errors, stack traces) as `dast_finding`. |
| `analyzers/software/fuzzing.py` | Fuzzing: malformed input sent to app parameters; crashes, 5xx errors, hangs recorded as `fuzz_crash`. |
| `target_agent/linux_collector.py` | Whitelisted read-only host collection: interfaces, routes, listening sockets, running services, firewall rules. No arbitrary command execution. |
| `tools/serve_demo_app.py` | Serves the plain Python functions of a demo app over HTTP (loopback only) so DAST and fuzzing have a running target. |
| `controlled_execution/` | Part 3: scoped transactional file remediation with snapshots and rollback, an optional service-restart hook, a checks-only mode, and independent file / command / TCP validation. |
| `reasoning/` | Part 2: correlation, context, LLM reasoning, remediation planning, the closed loop with controlled execution, audit log and report (see the section below). |
| `dashboard/`, `run_dashboard.py` | Local browser dashboard for demonstrations (see "Dashboard" below). |
| `benchmark.py`, `samples/` | Five deliberately vulnerable sample apps and a benchmark that runs them through the full loop. |
| `demo.py` | End-to-end demonstration. |

Design principles: traceability to raw output, explicit representation of failures, preserved contradictions, restricted collection, and authorization-first scanning.

## Planned Development

- A run against a real LLM: everything so far uses the offline rule-based stub (set `ANTHROPIC_API_KEY` to try the real path).
- Stronger isolation for controlled execution: a VM or container instead of a workspace folder with snapshots, plus locking, an operator approval step and signed packages.
- Further evidence sources (for example a full DAST engine such as OWASP ZAP, coverage-guided fuzzing).
- Multi-file code patches (a code patch currently changes only the file the finding is in).
- Firewall and ACL changes are only ever proposed; a person must apply them.

## Development Environment

- Python 3
- Git
- Nmap
- pytest
- Windows development environment
- Metasploitable virtual machine for authorized lab testing

The target Linux VM uses an older Python runtime, so target-side code must account for its compatibility constraints.

## Setup

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run the tests

```
python -m pytest -v
```

## Run the demo

Offline, using sample data:

```
python demo.py
```

Live runs (each option is independent):

```
python demo.py --live <TARGET_IP> --scope <ALLOWED_NETWORK>            # Nmap
python demo.py --semgrep-path <APP_FOLDER> --app-name <ASSET_NAME>      # Semgrep
python demo.py --requirements <requirements.txt> --app-name <ASSET_NAME> # pip-audit
python demo.py --app-url http://127.0.0.1:5000 --app-scope 127.0.0.1 \
               --endpoints "/search:q,/item:id" --fuzz --app-name <ASSET_NAME>  # DAST + fuzzing
```

To test plain Python sample code with DAST and fuzzing, first serve it (loopback only, run in an isolated lab VM):

```
python tools/serve_demo_app.py --path samples/demo-app --port 5000
```

It prints the exact `demo.py` command to run in a second terminal. For an endpoint that rejects arbitrary text, give a known-good value as `param=value`, for example `--endpoints "/calc:expr=2"`. Use `--semgrep-config <rules.yaml>` to run Semgrep offline with local rules, and `--resolve-deps` for unpinned requirements files (pip-audit is otherwise run in pinned mode and installs nothing).

`--app-name` becomes the evidence `target` for software findings and must match the asset name used by the downstream JANUS layers.

Output: `data/cases/<case_id>/bundle.json` plus raw artifacts under `data/cases/<case_id>/raw/`.

## Cyber Reasoning & Remediation Layer

Consumes `bundle.json` from the Evidence layer and produces explainable remediation packages.

```
bundle.json -> correlate -> context -> reason (LLM) -> remediate (LLM) -> remediation_packages.json
                                                                  ^                  |
                                                                  +-- refine <-- validation result
```

| Module | Purpose |
| --- | --- |
| `reasoning/models.py` | Contracts: `Finding`, `RemediationPackage`, `ValidationResult` (`NOT_RUN` never counts as a pass). |
| `reasoning/correlator.py` | Merges evidence into deduplicated findings; heuristic confidence across independent tools. |
| `reasoning/context.py` | Adds network/host context from the bundle; unknowns are listed as `data_gaps`, never assumed. |
| `reasoning/assets.py`, `config/assets.json` | Explicit software-target -> host/port map (the evidence layer does not link them). |
| `reasoning/reasoner.py`, `remediation.py` | LLM steps. Output is schema-validated, evidence citations are checked, bad output is retried then rejected. |
| `reasoning/patching.py` | Strict pure-Python unified-diff applier: a patch is accepted only if it applies exactly to the real file. |
| `reasoning/decisionlog.py` | Append-only audit log (`decisions.jsonl`) of every LLM exchange with prompt hashes. |
| `reasoning/linker.py` | Ties web findings (URL) to code findings (file:line) through the target's route map, strictly (same function, plausible symptom). |
| `reasoning/handoff.py` | Converts a reasoning package into `controlled_execution`'s format (full file content + `expected_sha256`, host target, concrete checks) and converts its result back. Refuses to run with weaker validation than required. |
| `reasoning/closed_loop.py`, `validation_plan.py` | Execute -> validate -> refine loop (max 3 attempts, then escalate to a human). Validation commands come from an operator-written JSON plan, never from the LLM; the same list is the executor's allow-list. |
| `benchmark.py` | Runs every `samples/*` app through the full loop and prints/saves metrics (patch success rate, first-attempt rate, confirmed fixes, regression pass rate, time, citation coverage). |
| `reasoning/report.py` | Builds `report.html`: one self-contained page (before vs after, reasoning with cited evidence, colored diff, per-check results, earlier attempts). All tool/model text is HTML-escaped. |
| `reasoning/llm.py`, `stub.py` | `LLMClient` interface, Anthropic HTTPS client, scripted test LLM, offline rule-based stub. |

Run (offline, no API key; the stub is rule-based, not real AI):

```
python demo.py
python demo_reasoning.py             # reason + propose a fix
python demo_reasoning.py --execute   # also apply it with controlled_execution, validate, roll back on failure
```

With `--execute` the demo copies `samples/demo-app` into `data/cases/<case>/workspace`, applies the fix there, and runs
`check_exploit.py` (the SQL injection must no longer work), `check_regression.py` (login must still work) and
`check_static_scan.py` (a stand-in for re-running Semgrep). The validation commands live in `samples/demo-app/validation.json`.

Output under `data/cases/<case_id>/reasoning/`: `report.html` (open in a browser), `remediation_packages.json`, `analysis.json`, `decisions.jsonl`.
Install test dependencies with `pip install -r requirements.txt`.
Real model: set `ANTHROPIC_API_KEY` (optionally `JANUS_LLM_MODEL`) and run `python demo_reasoning.py --llm anthropic`.

Samples and benchmark: `samples/` holds five deliberately vulnerable apps (SQL injection, path traversal, hard-coded secret,
eval injection, weak password hash), each with an exploit check, a regression check and a recorded Semgrep result (`semgrep.json`,
sample data, not a live scan). `python benchmark.py` runs all of them. With the offline stub it only proves the pipeline works
(the stub knows four of the five patterns on purpose, so one ends as "needs a human"); run it with `--llm anthropic` for a real measurement.

Before/after: before applying a fix, the loop runs the same checks on the unmodified code (a no-op rewrite through the executor),
so the report can show a check failing before and passing after.

Reasoning-layer limitations: the Anthropic client has not been run against the live API; code patches, simple config edits (`key value`, `key=value`, `key: value`) and `requirements.txt` pins are executed
automatically; firewall/ACL changes are proposed but always handed to a human; the reasoner reads source from the same
workspace the executor writes to; code patches are single-file;
SAST and DAST findings are not yet linked (needs a route-to-code map); firewall/ACL changes are proposals that always require approval.

## Demo web app (for DAST and fuzzing)

Two helpers exist: `tools/serve_demo_app.py` (serves the plain functions of any sample over HTTP) and `samples/demo-app/server.py` (a purpose-built web front end for the demo app, used by the dashboard and its tests).

`samples/demo-app/server.py` serves the vulnerable demo app over HTTP so the dynamic scanners have a running target.
It listens on `127.0.0.1` only and refuses anything else unless `--allow-remote` is passed. It is vulnerable on purpose
(SQL injection reachable from `/login`, tracebacks returned on errors). Never expose it to a real network.

```
# window 1: leave running
python samples/demo-app/server.py

# window 2
python demo.py --app-url http://127.0.0.1:5000 --app-scope 127.0.0.1 --endpoints "/login:username|password" --fuzz --app-name demo-app
python demo_reasoning.py --execute --open
```

Tests show the scanners find the SQL error, the leaked traceback and a server error before the fix and none of them
against a fixed copy (`tests/test_demo_server.py`). After a fix is applied to `app.py`, restart the server to serve the new code.

Linking web findings to code: DAST/fuzzing findings are located by URL and SAST findings by file and line, so
`config/assets.json` can map a target's routes to code, e.g. `"routes": {"/login": {"file": "app.py", "function": "login"}}`.
A web finding is linked to a code finding only if its route maps to a function that contains the code finding's line and its
type is a plausible symptom of that flaw (`reasoning/linker.py`); header findings such as a missing CSP are never linked.
Linked findings are not fixed separately: they go to the model as extra evidence, and after a verified fix they are reported as
"likely addressed, re-scan to confirm" (no dynamic re-scan is run automatically; restart the app and run the scanners again).

## Dashboard (for demonstrations)

A browser dashboard that runs the whole pipeline and shows it live, so the project can be demonstrated without a terminal.

```
python run_dashboard.py          # opens http://127.0.0.1:8750
```

It runs the demo scenario (recorded Nmap, Semgrep and pip-audit data, plus an optional LIVE DAST and fuzzing scan of the demo web app that it
starts for you), shows each finding being reasoned about, tested before the fix and checked after it, then the results and the full report.
After a verified fix, "Re-scan the fixed app" restarts the app from the fixed code and runs DAST and fuzzing again, so web findings become
"confirmed resolved" or "still present" instead of "likely addressed". "Run benchmark" runs all five sample apps and shows the metrics.

The reasoning model is the offline stub by default (the page says so); Claude can be chosen only if `ANTHROPIC_API_KEY` is set.
Safety: it listens on 127.0.0.1 only, checks the Host header, needs a per-session token for every call, accepts only booleans and a model name from the
page, and can only act on the demo app (it cannot be pointed at another computer). Generated files go to `data/dashboard/` (git-ignored) and the
dashboard only ever deletes a folder it created. Code: `dashboard/`. Standard library only.

## Known Limitations

- The Semgrep and pip-audit adapters were checked against real output from those tools (Semgrep 1.187, pip-audit 2.10) in a Linux test environment; Nmap parsing and the DAST/fuzzing adapters were developed against sample and locally served test applications. Re-validate each on the project's own machine and targets.
- DAST and fuzzing are lightweight, standard-library probes written for JANUS, not a replacement for a full scanner or coverage-guided fuzzer. They were tested against a deliberately weak local test app, not yet against the project's demo application.
- pip-audit reports no severity, so dependency findings are given `medium` severity and flagged `severity_assumed`. By default pip-audit is run in pinned mode (`name==version` requirements only) so that no vulnerable package is installed.
- Where a CWE is known it is stored as a list in `evidence_data["cwe"]` (for example `["CWE-89"]`); the key is omitted when no CWE is known. DAST maps each check to its CWE; fuzzing only adds one when the cause is known.
- Firewall listing normally needs root; without it the failure is recorded explicitly as `collection_failed`.
- `linux_collector.py` contains controller-side code requiring Python 3.7+; it has not been run on the target VM's own Python.
- Scope checking is enforced where a `scope` is passed. DAST and fuzzing require one; the Nmap helper treats it as optional, so entry points must always supply one.
- Storage is file-based JSON, suitable for lab-scale use, not concurrent multi-writer use.
- Context correlation, reasoning, remediation, validation and reporting are separate JANUS components.

## Safety and Scope

JANUS is being developed for authorized security testing in controlled environments. Scanning, probing, fuzzing and evidence collection should only be performed against systems for which permission has been granted. DAST and fuzzing refuse targets outside the supplied allow-list and never follow redirects.

## Project Status

**Research prototype — under active development.**

JANUS does not currently guarantee vulnerability discovery, successful remediation, or production-safe autonomous changes.

## Results

*To be completed from real lab runs. Do not record figures that were not measured.*