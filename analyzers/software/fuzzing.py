"""
Fuzzing adapter for JANUS.

Sends malformed and boundary-case input to the parameters of a RUNNING web
application and records inputs that crash it or make it misbehave
(finding_type="fuzz_crash", source="fuzzer"). Same safety rules as DAST:
scope is required, http/https only, no redirects, request budget enforced.

False-positive control: an endpoint that already fails on a benign baseline
request is not reported (the input did not cause that failure). Fuzzing
stops as soon as the service stops answering, so a dead service is not
hammered further.
"""

import json
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analyzers.software.dast import (
    DastError, http_request, normalize_endpoints, split_param, validate_base_url, STACK_TRACE,
)
from evidence.models import Evidence, make_evidence_id
from evidence.normalizer import normalize_many

TOOL_VERSION = "janus-fuzzer 1.0"
DEFAULT_PARAMS = ("q", "id", "name", "search")

# Deterministic corpus: same run, same inputs, reproducible evidence.
PAYLOADS: List[Tuple[str, str]] = [
    ("empty", ""),
    ("long_string", "A" * 5000),
    ("format_string", "%s%s%s%n%x%x%x"),
    ("null_byte", "a\x00b"),
    ("unicode", "\U0001F4A5\u202e\u6f22\u5b57"),
    ("negative_int", "-1"),
    ("huge_int", "9" * 40),
    ("nan", "NaN"),
    ("sql_quote", "'\" OR '1'='1"),
    ("path_traversal", "../../../../etc/passwd"),
    ("template", "{{7*7}}${7*7}"),
    ("html", "<script>x</script>"),
    ("newline", "a\r\nX-Injected: 1"),
    ("json_garbage", '{"a":['),
]

_SEVERITY = {  # kind -> (severity, confidence)
    "server_error": ("medium", 0.8),
    "stack_trace": ("medium", 0.9),
    "timeout": ("medium", 0.6),
    "connection_error": ("high", 0.7),
    "service_down": ("high", 0.9),
}
_DESCRIPTION = {
    "server_error": "returned a server error (5xx)",
    "stack_trace": "exposed a stack trace",
    "timeout": "stopped responding (possible hang / denial of service)",
    "connection_error": "dropped the connection",
    "service_down": "left the service unreachable (likely crash)",
}


def run_fuzz(base_url: str, scope, endpoints=None, methods: Sequence[str] = ("GET", "POST"),
             max_requests: int = 300, timeout: float = 5) -> str:
    """Fuzz the given endpoints/parameters and return the results as JSON text."""
    base = validate_base_url(base_url, scope)
    targets = normalize_endpoints(endpoints, DEFAULT_PARAMS)

    crashes: List[Dict[str, Any]] = []
    errors: List[str] = []
    state = {"requests": 0}

    def send(method: str, path: str, param: str, value: str):
        if state["requests"] >= max_requests:
            return None
        state["requests"] += 1
        if method == "GET":
            url = base + path + "?" + urllib.parse.urlencode({param: value})
            return http_request(url, "GET", timeout=timeout)
        return http_request(base + path, method, form={param: value}, timeout=timeout)

    def service_alive() -> bool:
        return http_request(base + "/", timeout=timeout)["error"] is None

    stop = False
    first = True
    for path, params in targets.items():
        for method in methods:
            for spec in params:
                param, good_value = split_param(spec)
                baseline = send(method, path, param, good_value)
                if baseline is None:
                    errors.append("request budget reached; fuzzing incomplete")
                    stop = True
                    break
                if baseline["error"]:
                    if first:
                        raise DastError(f"Target unreachable ({baseline['error']}): {base}{path}")
                    errors.append(f"{method} {path}?{param}: baseline failed ({baseline['error']})")
                    continue
                first = False
                baseline_5xx = baseline["status"] is not None and baseline["status"] >= 500
                baseline_trace = bool(STACK_TRACE.search(baseline["body"] or ""))
                if baseline_5xx:
                    errors.append(f"{method} {path}?{param}: already returns "
                                  f"{baseline['status']} on benign input; not fuzzed")
                    continue

                for name, payload in PAYLOADS:
                    r = send(method, path, param, payload)
                    if r is None:
                        errors.append("request budget reached; fuzzing incomplete")
                        stop = True
                        break
                    kind = None
                    if r["error"] == "timeout":
                        kind = "timeout"
                    elif r["error"]:
                        kind = "connection_error"
                    elif r["status"] >= 500:
                        kind = "server_error"
                    elif STACK_TRACE.search(r["body"] or "") and not baseline_trace:
                        kind = "stack_trace"
                    if kind is None:
                        continue
                    crashes.append({
                        "kind": kind, "endpoint": path, "param": param, "method": method,
                        "payload_name": name, "payload_preview": repr(payload[:60]),
                        "status": r["status"], "error": r["error"],
                    })
                    if kind in ("timeout", "connection_error") and not service_alive():
                        crashes.append({
                            "kind": "service_down", "endpoint": path, "param": param,
                            "method": method, "payload_name": name,
                            "payload_preview": repr(payload[:60]), "status": None,
                            "error": "service unreachable after this input",
                        })
                        errors.append("fuzzing stopped: service stopped responding")
                        stop = True
                        break
                if stop:
                    break
            if stop:
                break
        if stop:
            break

    return json.dumps({
        "tool": "janus-fuzzer", "version": "1.0", "base_url": base,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "requests_made": state["requests"], "payloads": [n for n, _ in PAYLOADS],
        "crashes": crashes, "errors": errors,
    }, indent=2)


def fuzz_to_evidence(json_text: str, case_id: str, target: str,
                     raw_ref: str = None) -> Tuple[List[Evidence], List[Dict[str, Any]]]:
    """Convert run_fuzz() output into (evidence, errors); `target` = asset name."""
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise DastError(f"Malformed fuzzing JSON: {exc}") from exc
    if not isinstance(data, dict) or "crashes" not in data:
        raise DastError("Not fuzzer output (no 'crashes' key)")

    base = data.get("base_url", "")
    records = []
    for c in data["crashes"]:
        kind = c.get("kind", "unknown")
        severity, confidence = _SEVERITY.get(kind, ("medium", 0.5))
        records.append({
            "evidence_id": make_evidence_id(
                "FUZZ", case_id, target, kind, c.get("method"), c.get("endpoint"),
                c.get("param"), c.get("payload_name")),
            "category": "software",
            "target": target,
            "finding_type": "fuzz_crash",
            "severity": severity,
            "confidence": confidence,
            "description": (f"{c.get('method')} {c.get('endpoint')} parameter "
                            f"'{c.get('param')}' {_DESCRIPTION.get(kind, kind)} "
                            f"on input '{c.get('payload_name')}'"),
            "location": f"{base}{c.get('endpoint')}?{c.get('param')}",
            "evidence_data": {**c, **({"cwe": ["CWE-209"]} if kind == "stack_trace" else {})},
        })

    evidence, errors = normalize_many(
        records, source="fuzzer", case_id=case_id,
        tool_version=TOOL_VERSION, raw_ref=raw_ref)

    for message in data.get("errors", []) or []:
        evidence.append(Evidence(
            evidence_id=make_evidence_id("FUZZ", case_id, target, "scan_error", message),
            source="fuzzer", category="software", target=target,
            finding_type="scan_error", severity="info", confidence=1.0,
            description=f"Fuzzing limitation: {message}",
            evidence_data={"error": message}, case_id=case_id,
            tool_version=TOOL_VERSION, raw_ref=raw_ref,
        ))
    return evidence, errors