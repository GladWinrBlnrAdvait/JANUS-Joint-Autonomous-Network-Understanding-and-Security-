"""
JANUS Evidence Layer demo.

Offline (sample data, no tools needed):
    python demo.py

Live runs (each flag is optional and independent):
    python demo.py --live 192.168.56.10 --scope 192.168.56.0/24     # real Nmap
    python demo.py --semgrep-path path\\to\\app --app-name demo-app    # real Semgrep
    python demo.py --requirements path\\to\\requirements.txt           # real pip-audit
    python demo.py --app-url http://127.0.0.1:5000 --app-scope 127.0.0.1 \\
                   --endpoints "/search:q,/item:id" --fuzz               # real DAST (+ fuzzing)

--app-name must match the app name in config/assets.json so the downstream
layers can link software evidence to the right asset.
"""

import argparse
import json

from analyzers.network.nmap_analyzer import nmap_xml_to_evidence, run_nmap_xml
from analyzers.software.dast import dast_to_evidence, run_dast
from analyzers.software.dependencies import dependency_to_evidence, run_pip_audit
from analyzers.software.fuzzing import fuzz_to_evidence, run_fuzz
from analyzers.software.semgrep_adapter import run_semgrep, semgrep_to_evidence
from evidence.bundle import export_case_bundle
from evidence.scope import AuthorizedScope
from evidence.store import EvidenceStore
from target_agent.linux_collector import collect_host_evidence

SAMPLE_NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95"><host><status state="up"/>
<address addr="192.168.56.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6" method="probed"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/></port>
</ports></host></nmaprun>"""

SAMPLE_SEMGREP = json.dumps({"version": "1.80.0", "results": [{
    "check_id": "python.flask.sql-injection", "path": "app.py",
    "start": {"line": 42}, "end": {"line": 42},
    "extra": {"message": "User input flows into SQL query", "severity": "ERROR",
              "metadata": {"confidence": "HIGH", "cwe": ["CWE-89"]}}}], "errors": []})

SAMPLE_PIP_AUDIT = json.dumps({"dependencies": [{
    "name": "flask", "version": "0.5", "vulns": [{
        "id": "PYSEC-2019-179", "fix_versions": ["1.0"],
        "aliases": ["CVE-2018-1000656"], "description": "DoS via crafted JSON"}]}],
    "fixes": []})


def parse_endpoints(text):
    """'/search:q|name,/item:id' -> {'/search': ['q', 'name'], '/item': ['id']}"""
    if not text:
        return None
    result = {}
    for part in text.split(","):
        path, _, params = part.partition(":")
        result[path.strip()] = [p for p in params.split("|") if p] or ["q", "id", "name"]
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", help="target to scan with real Nmap")
    parser.add_argument("--scope", help="allowed network, e.g. 192.168.56.0/24")
    parser.add_argument("--semgrep-path", help="folder to scan with real Semgrep")
    parser.add_argument("--requirements", help="requirements.txt to audit with real pip-audit")
    parser.add_argument("--resolve-deps", action="store_true",
                        help="let pip-audit resolve/install unpinned requirements (default: pinned only)")
    parser.add_argument("--semgrep-config", default="auto",
                        help='Semgrep rules: "auto" (needs internet), "p/python", or a rules .yaml file')
    parser.add_argument("--app-url", help="base URL of the RUNNING app for DAST/fuzzing")
    parser.add_argument("--app-scope", help="host allowed for DAST/fuzzing, e.g. 127.0.0.1")
    parser.add_argument("--endpoints",
                        help='paths and params, e.g. "/search:q,/item:id". Use param=value to give a '
                             'known-good value for endpoints that reject arbitrary text: "/calc:expr=2"')
    parser.add_argument("--fuzz", action="store_true", help="also fuzz the app (needs --app-url)")
    parser.add_argument("--app-name", default="demo-app",
                        help="asset name for software evidence (match config/assets.json)")
    parser.add_argument("--case", default="CASE-DEMO")
    args = parser.parse_args()

    store = EvidenceStore("data")
    target = args.live or "192.168.56.10"

    # 1. network evidence (raw output preserved)
    if args.live:
        if not args.scope:
            raise SystemExit("--live requires --scope (authorized network)")
        xml = run_nmap_xml(target, scope=AuthorizedScope([args.scope]))
    else:
        xml = SAMPLE_NMAP
    ref = store.save_raw(args.case, "nmap", target, xml, "xml")
    store.add_many(nmap_xml_to_evidence(xml, args.case, raw_ref=ref))

    # 2. SAST evidence (real Semgrep if a path is given)
    semgrep_json = run_semgrep(args.semgrep_path, config=args.semgrep_config) if args.semgrep_path else SAMPLE_SEMGREP
    ref = store.save_raw(args.case, "semgrep", args.app_name, semgrep_json, "json")
    sast, errors = semgrep_to_evidence(semgrep_json, args.case, args.app_name, raw_ref=ref)
    store.add_many(sast)
    if errors:
        print(f"Semgrep records that could not be normalized: {errors}")

    # 3. dependency evidence (real pip-audit if a file is given)
    audit_json = run_pip_audit(args.requirements, resolve=args.resolve_deps) if args.requirements else SAMPLE_PIP_AUDIT
    ref = store.save_raw(args.case, "pip-audit", args.app_name, audit_json, "json")
    store.add_many(dependency_to_evidence(audit_json, args.case, args.app_name, raw_ref=ref))

    # 4. dynamic evidence (DAST, optionally fuzzing) against the running app
    if args.app_url:
        if not args.app_scope:
            raise SystemExit("--app-url requires --app-scope (authorized host)")
        app_scope = AuthorizedScope([args.app_scope])
        endpoints = parse_endpoints(args.endpoints)

        raw = run_dast(args.app_url, app_scope, endpoints=endpoints)
        ref = store.save_raw(args.case, "dast", args.app_name, raw, "json")
        dast, errors = dast_to_evidence(raw, args.case, args.app_name, raw_ref=ref)
        store.add_many(dast)
        if errors:
            print(f"DAST records that could not be normalized: {errors}")

        if args.fuzz:
            raw = run_fuzz(args.app_url, app_scope, endpoints=endpoints)
            ref = store.save_raw(args.case, "fuzzer", args.app_name, raw, "json")
            fuzz, errors = fuzz_to_evidence(raw, args.case, args.app_name, raw_ref=ref)
            store.add_many(fuzz)
            if errors:
                print(f"Fuzzing records that could not be normalized: {errors}")
    elif args.fuzz:
        raise SystemExit("--fuzz requires --app-url")

    # 5. host evidence (needs Linux; elsewhere it records explicit failures)
    store.add_many(collect_host_evidence(args.case, target, store=store))

    # 6. hand-off bundle for the next JANUS layers
    path = export_case_bundle(store, args.case)
    summary = json.load(open(path))["summary"]
    print(f"Bundle written to {path}")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()