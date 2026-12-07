"""
DAST (dynamic testing) adapter for JANUS.

Sends a small, bounded set of HTTP probes to a RUNNING web application and
turns what it observes into Evidence (finding_type="dast_finding",
source="dast"). Only authorized targets are tested: the host must be in the
AuthorizedScope, scheme must be http/https, and redirects are never followed
(a redirect could otherwise leave the authorized scope).

Checks: missing security headers, server/technology banners, cookie flags,
unescaped input reflection, SQL error messages, stack-trace disclosure.

Usage:
    raw = run_dast("http://127.0.0.1:5000", scope, endpoints={"/search": ["q"]})
    evidence, errors = dast_to_evidence(raw, "CASE-1", "demo-app")
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from evidence.models import Evidence, make_evidence_id
from evidence.normalizer import normalize_many

TOOL_VERSION = "janus-dast 1.0"
MAX_BODY = 200_000
USER_AGENT = "JANUS-DAST/1.0 (authorized security testing)"
DEFAULT_PARAMS = ("q", "search", "id", "name", "query")

REFLECTION_MARKER = "jnsprobe7x7"
REFLECTION_PROBE = REFLECTION_MARKER + '<i>"'
SQL_ERROR = re.compile(
    r"(sql syntax|sqlite3?\.|sqlite error|mysqli?_|psycopg2|pg_query|"
    r"postgresql.{0,40}error|ORA-\d{5}|unclosed quotation mark|"
    r"odbc.{0,40}driver|SQLSTATE\[)", re.IGNORECASE)
STACK_TRACE = re.compile(
    r"(Traceback \(most recent call last\)|\bat java\.|System\.\w+Exception|Stack trace:)")


class DastError(Exception):
    """The DAST scan could not run."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None          # never follow redirects: they could leave the scope


_OPENER = urllib.request.build_opener(_NoRedirect)


# ----------------------------------------------------------------- HTTP ----

def validate_base_url(base_url: str, scope) -> str:
    """Check scheme and scope before any request is made."""
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise DastError(f"Only http/https URLs are supported: {base_url!r}")
    if parsed.username or parsed.password:
        raise DastError("Credentials in the URL are not allowed")
    scope.require(parsed.hostname)           # raises ScopeError if not authorized
    return base_url.rstrip("/")


def _result(status, headers, body: bytes) -> Dict[str, Any]:
    return {
        "status": status,
        "headers": {k.lower(): v for k, v in headers.items()},
        "cookies": headers.get_all("Set-Cookie") or [],
        "body": body.decode("utf-8", errors="replace"),
        "error": None,
    }


def http_request(url: str, method: str = "GET", form: Optional[Dict[str, str]] = None,
                 timeout: float = 10) -> Dict[str, Any]:
    """One HTTP request. Never raises for network problems: returns `error`."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    request = urllib.request.Request(
        url, data=data, method=method, headers={"User-Agent": USER_AGENT})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return _result(response.status, response.headers, response.read(MAX_BODY))
    except urllib.error.HTTPError as exc:     # 3xx/4xx/5xx still carry a response
        return _result(exc.code, exc.headers, exc.read(MAX_BODY))
    except TimeoutError:
        return {"status": None, "headers": {}, "cookies": [], "body": "", "error": "timeout"}
    except urllib.error.URLError as exc:
        kind = "timeout" if isinstance(exc.reason, TimeoutError) else f"connection: {exc.reason}"
        return {"status": None, "headers": {}, "cookies": [], "body": "", "error": kind}
    except Exception as exc:                  # reset, bad status line, etc.
        return {"status": None, "headers": {}, "cookies": [], "body": "",
                "error": f"connection: {type(exc).__name__}"}


def normalize_endpoints(endpoints, default_params: Sequence[str]) -> Dict[str, List[str]]:
    """Accept a list of paths or a {path: [params]} dict."""
    if endpoints is None:
        endpoints = ["/"]
    if isinstance(endpoints, dict):
        return {path: list(params) for path, params in endpoints.items()}
    return {path: list(default_params) for path in endpoints}


def split_param(spec: str) -> Tuple[str, str]:
    """'expr=2' -> ('expr', '2'); 'q' -> ('q', 'test').
    The value is a known-good input for endpoints that reject arbitrary text (for example a
    calculator that only accepts numbers), so the baseline request is valid. Only the name is
    ever reported as the parameter."""
    name, sep, value = str(spec).partition("=")
    return name, (value if sep and value else "test")


# ----------------------------------------------------------------- scan ----

def run_dast(base_url: str, scope, endpoints: Union[None, Sequence[str], Dict] = None,
             max_requests: int = 200, timeout: float = 10) -> str:
    """
    Probe the application and return the observations as JSON text
    (preserve it with EvidenceStore.save_raw, then pass it to dast_to_evidence).
    `scope` is required: active testing is never run without an allow-list.
    """
    base = validate_base_url(base_url, scope)
    targets = normalize_endpoints(endpoints, DEFAULT_PARAMS)
    https = base.lower().startswith("https://")

    observations: List[Dict[str, Any]] = []
    errors: List[str] = []
    state = {"requests": 0}

    def send(path: str, query: Optional[Dict[str, str]] = None):
        if state["requests"] >= max_requests:
            return None
        state["requests"] += 1
        url = base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return http_request(url, timeout=timeout)

    def obs(check, endpoint, severity, confidence, description, param=None, **data):
        observations.append({
            "check": check, "endpoint": endpoint, "param": param,
            "severity": severity, "confidence": confidence,
            "description": description, "data": data,
        })

    first = True
    for path, params in targets.items():
        page = send(path)
        if page is None:
            errors.append("request budget reached; scan incomplete")
            break
        if page["error"]:
            if first:
                raise DastError(f"Target unreachable ({page['error']}): {base}{path}")
            errors.append(f"{path}: {page['error']}")
            continue
        first = False
        _check_page(path, page, https, obs)

        for spec in params:
            param, good_value = split_param(spec)
            baseline = send(path, {param: good_value})
            probe = send(path, {param: REFLECTION_PROBE})
            sqlish = send(path, {param: "'"})
            if baseline is None or probe is None or sqlish is None:
                errors.append("request budget reached; scan incomplete")
                break
            if probe["body"] and REFLECTION_PROBE in probe["body"]:
                obs("reflected_input_unescaped", path, "medium", 0.6,
                    f"Parameter '{param}' is reflected without HTML escaping",
                    param=param, status=probe["status"])
            if (sqlish["body"] and SQL_ERROR.search(sqlish["body"])
                    and not SQL_ERROR.search(baseline["body"] or "")):
                obs("sql_error_message", path, "high", 0.7,
                    f"A single quote in '{param}' triggers a database error message",
                    param=param, status=sqlish["status"])
            for r in (baseline, probe, sqlish):
                if r["body"] and STACK_TRACE.search(r["body"]):
                    obs("stack_trace_disclosure", path, "medium", 0.9,
                        "Response exposes a stack trace", param=param, status=r["status"])
                    break

    return json.dumps({
        "tool": "janus-dast", "version": "1.0", "base_url": base,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "requests_made": state["requests"],
        "observations": observations, "errors": errors,
    }, indent=2)


def _check_page(path, page, https, obs):
    headers = page["headers"]
    csp = headers.get("content-security-policy", "")

    if not csp:
        obs("missing_csp", path, "low", 1.0, "Content-Security-Policy header is missing")
    if "x-content-type-options" not in headers:
        obs("missing_x_content_type_options", path, "low", 1.0,
            "X-Content-Type-Options header is missing")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        obs("missing_clickjacking_protection", path, "low", 1.0,
            "Neither X-Frame-Options nor CSP frame-ancestors is set")
    if https and "strict-transport-security" not in headers:
        obs("missing_hsts", path, "low", 1.0, "Strict-Transport-Security header is missing")

    server = headers.get("server", "")
    if re.search(r"\d", server):
        obs("server_version_disclosure", path, "low", 1.0,
            f"Server header discloses a version: {server}", banner=server)
    if "x-powered-by" in headers:
        obs("technology_disclosure", path, "low", 1.0,
            f"X-Powered-By discloses the technology: {headers['x-powered-by']}",
            banner=headers["x-powered-by"])

    for cookie in page["cookies"]:
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        missing = [flag for flag, present in (
            ("HttpOnly", "httponly" in lowered),
            ("SameSite", "samesite" in lowered),
            ("Secure", "secure" in lowered or not https)) if not present]
        if missing:
            obs("insecure_cookie_flags", path, "low", 1.0,
                f"Cookie '{name}' is missing: {', '.join(missing)}",
                cookie=name, missing=missing)

    if page["body"] and STACK_TRACE.search(page["body"]):
        obs("stack_trace_disclosure", path, "medium", 0.9,
            "Page exposes a stack trace", status=page["status"])


# ------------------------------------------------------------- evidence ----

def dast_to_evidence(json_text: str, case_id: str, target: str,
                     raw_ref: str = None) -> Tuple[List[Evidence], List[Dict[str, Any]]]:
    """
    Convert run_dast() output into (evidence, errors). `target` must be the
    asset name used by the rest of JANUS (e.g. as listed in config/assets.json).
    Scan limitations (budget reached, unreachable pages) become explicit
    'scan_error' evidence instead of being dropped.
    """
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise DastError(f"Malformed DAST JSON: {exc}") from exc
    if not isinstance(data, dict) or "observations" not in data:
        raise DastError("Not DAST output (no 'observations' key)")

    base = data.get("base_url", "")
    records = []
    for o in data["observations"]:
        endpoint = o.get("endpoint", "/")
        param = o.get("param")
        records.append({
            "evidence_id": make_evidence_id(
                "DAST", case_id, target, o.get("check"), endpoint, param),
            "category": "software",
            "target": target,
            "finding_type": "dast_finding",
            "severity": o.get("severity"),
            "confidence": o.get("confidence"),
            "description": o.get("description", ""),
            "location": base + endpoint + (f"?{param}" if param else ""),
            "evidence_data": {"check": o.get("check"), "endpoint": endpoint,
                              "param": param, **(o.get("data") or {})},
        })

    evidence, errors = normalize_many(
        records, source="dast", case_id=case_id,
        tool_version=TOOL_VERSION, raw_ref=raw_ref)

    for message in data.get("errors", []) or []:
        evidence.append(Evidence(
            evidence_id=make_evidence_id("DAST", case_id, target, "scan_error", message),
            source="dast", category="software", target=target,
            finding_type="scan_error", severity="info", confidence=1.0,
            description=f"DAST limitation: {message}",
            evidence_data={"error": message}, case_id=case_id,
            tool_version=TOOL_VERSION, raw_ref=raw_ref,
        ))
    return evidence, errors