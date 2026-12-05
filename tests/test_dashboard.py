"""The dashboard: security of the local server, and the full run -> results -> re-scan flow."""

import http.client
import json
import re
import threading
import time
from pathlib import Path

import pytest

from dashboard import tasks
from dashboard.server import make_server


@pytest.fixture
def srv(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    s = make_server(port=0, data_root=tmp_path / "dash")
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


class Client:
    def __init__(self, srv):
        self.srv, self.port = srv, srv.server_port

    def call(self, method, path, body=None, token=True, headers=None, raw=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            h["X-JANUS-Token"] = self.srv.token
        data = raw
        if body is not None:
            h["Content-Type"] = "application/json"
            data = json.dumps(body)
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        payload = r.read().decode("utf-8")
        conn.close()
        try:
            payload = json.loads(payload)
        except ValueError:
            pass
        return r.status, payload, dict(r.getheaders())

    def wait(self):
        while True:
            state = self.call("GET", "/api/state")[1]
            if state["status"] != "running":
                return state
            time.sleep(0.2)


# ------------------------------------------------------------------ security
def test_page_carries_the_token_and_a_strict_policy(srv):
    status, html, headers = Client(srv).call("GET", "/", token=False)
    assert status == 200 and srv.token in html
    csp = headers["Content-Security-Policy"]
    nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
    assert f'nonce="{nonce}"' in html and "default-src 'none'" in csp and headers["X-Frame-Options"] == "DENY"
    assert "https://" not in html and "http://" not in html.replace("http://127.0.0.1", "")   # no external resources


@pytest.mark.parametrize("method,path", [("GET", "/api/state"), ("GET", "/api/result"), ("GET", "/report"),
                                          ("POST", "/api/run"), ("POST", "/api/reset")])
def test_api_needs_the_session_token(srv, method, path):
    assert Client(srv).call(method, path, body={} if method == "POST" else None, token=False)[0] == 403


def test_wrong_host_header_is_refused_to_stop_dns_rebinding(srv):
    c = Client(srv)
    assert c.call("GET", "/", token=False, headers={"Host": "evil.example:80"})[0] == 403
    assert c.call("GET", "/api/state", headers={"Host": "evil.example:80"})[0] == 403


def test_cross_site_and_malformed_posts_are_refused(srv):
    c = Client(srv)
    assert c.call("POST", "/api/run", {}, headers={"Origin": "http://evil.example"})[0] == 403
    assert c.call("POST", "/api/run", raw="{}", headers={"Content-Type": "text/plain"})[0] == 415
    assert c.call("POST", "/api/run", raw="[1]", headers={"Content-Type": "application/json"})[0] == 400
    assert c.call("POST", "/api/run", raw="x" * 5000, headers={"Content-Type": "application/json"})[0] == 413


@pytest.mark.parametrize("body", [{"live": "yes"}, {"execute": 1}, {"model": "gpt"}, {"model": ["stub"]}])
def test_the_page_can_only_choose_booleans_and_known_models(srv, body):
    assert Client(srv).call("POST", "/api/run", body)[0] == 400


def test_real_model_needs_an_api_key(srv):
    status, body, _ = Client(srv).call("POST", "/api/run", {"model": "anthropic"})
    assert status == 400 and "ANTHROPIC_API_KEY" in body["error"]


def test_report_is_sandboxed_and_state_never_contains_the_token(srv):
    c = Client(srv)
    _, _, headers = c.call("GET", "/report")
    assert "sandbox" in headers["Content-Security-Policy"]
    assert srv.token not in json.dumps(c.call("GET", "/api/state")[1])


def test_clear_data_refuses_a_folder_it_did_not_create(tmp_path):
    foreign = tmp_path / "precious"
    foreign.mkdir()
    (foreign / "notes.txt").write_text("keep me")
    with pytest.raises(RuntimeError, match="not created by the dashboard"):
        tasks.clear_data(tasks.Config(Path(__file__).resolve().parent.parent, foreign))
    assert (foreign / "notes.txt").exists()


def test_only_one_run_at_a_time_and_nothing_to_rescan_before_a_run(srv):
    c = Client(srv)
    assert c.call("POST", "/api/rescan", {})[0] == 409
    assert srv.state.try_start("demo", {}, tasks.DEMO_STEPS)
    assert c.call("POST", "/api/run", {})[0] == 409
    assert c.call("POST", "/api/reset", {})[0] == 409


# ------------------------------------------------------------------ the flow
def test_full_run_results_rescan_and_reset(srv):
    c = Client(srv)
    assert c.call("POST", "/api/run", {"live": True, "execute": True, "model": "stub"})[0] == 202
    st = c.wait()
    assert st["status"] == "done", st["error"]
    assert [s["state"] for s in st["steps"]] == ["done"] * 6
    assert st["can_rescan"] and "stub" in st["labels"]["model"]

    result = c.call("GET", "/api/result")[1]
    assert result["total"] == 11 and len(result["findings"]) == 5
    fixed = next(f for f in result["findings"] if f["outcome"] == "accepted")
    assert {x["name"]: (x["passed"]) for x in fixed["before"]}["security_retest"] is False
    assert {x["name"]: (x["passed"]) for x in fixed["after"]}["security_retest"] is True
    assert fixed["diff"] and len(fixed["linked"]) == 6

    assert c.call("POST", "/api/rescan", {})[0] == 202
    st = c.wait()
    assert st["status"] == "done", st["error"]
    assert st["rescan"] == {"resolved": 6, "still_present": 0} and not st["can_rescan"]
    assert len(st["findings"]) == 5                                      # no stray rows for linked findings
    result = c.call("GET", "/api/result")[1]
    assert {x["outcome"] for x in next(f for f in result["findings"] if f["linked"])["linked"]} == {"confirmed_resolved"}
    status, body, headers = c.call("GET", "/report")
    assert status == 200 and "Confirmed resolved by re-scan" in body

    assert c.call("POST", "/api/reset", {})[0] == 200
    assert c.call("GET", "/api/state")[1]["status"] == "idle" and c.call("GET", "/api/result")[1] == {"findings": []}


def test_run_without_the_live_scan_or_fix_still_works_and_cannot_rescan(srv):
    c = Client(srv)
    assert c.call("POST", "/api/run", {"live": False, "execute": False, "model": "stub"})[0] == 202
    st = c.wait()
    assert st["status"] == "done" and not st["can_rescan"]
    assert next(s for s in st["steps"] if s["id"] == "validate")["state"] == "skipped"
    outcomes = {f["outcome"] for f in c.call("GET", "/api/result")[1]["findings"]}
    assert "accepted" not in outcomes                                    # proposed only: nothing was applied


def test_benchmark_runs_all_five_apps(srv):
    c = Client(srv)
    assert c.call("POST", "/api/benchmark", {"live": False, "execute": True, "model": "stub"})[0] == 202
    st = c.wait()
    assert st["status"] == "done", st["error"]
    rows = st["benchmark"]["rows"]
    assert len(rows) == 5 and sum(r["outcome"] == "accepted" for r in rows) == 4
    assert st["benchmark"]["aggregate"]["confirmed_fixes"] == 4


# ------------------------------------------------------------------ dark mode
def test_page_has_a_theme_toggle_and_dark_styles(srv):
    _, html, _ = Client(srv).call("GET", "/", token=False)
    assert 'id="btnTheme"' in html and "body.dark" in html and "janus-theme" in html


def test_report_can_be_forced_dark_or_light_and_ignores_anything_else(srv):
    c = Client(srv)
    assert c.call("POST", "/api/run", {"live": False, "execute": False, "model": "stub"})[0] == 202
    assert c.wait()["status"] == "done"
    assert 'data-theme="dark"' in c.call("GET", "/report?theme=dark")[1]
    assert 'data-theme="light"' in c.call("GET", "/report?theme=light")[1]
    plain = c.call("GET", "/report?theme=%22%3E%3Cscript%3E")[1]       # hostile value: not echoed, not applied
    assert "data-theme" not in plain.split("<style>")[0] and "<script>" not in plain


def test_report_css_follows_the_os_unless_a_theme_is_forced():
    from reasoning.report import CSS
    assert ':root[data-theme="dark"]' in CSS and ':root:not([data-theme="light"])' in CSS
