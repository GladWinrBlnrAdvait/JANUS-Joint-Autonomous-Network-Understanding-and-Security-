"""The dashboard page (one self-contained HTML document; no external files or CDNs)."""

_TEMPLATE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JANUS Dashboard</title>
<style nonce="__NONCE__">
*{box-sizing:border-box}
body{margin:0;background:#f6f7fb;color:#1f2430;font:15px/1.5 "Segoe UI",system-ui,Arial,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:0 16px}
.top{background:#fff;border-bottom:3px solid #af241d;padding:12px 0;margin-bottom:18px}
.logo{font-size:26px;font-weight:800;letter-spacing:.14em;color:#af241d}
.tag{color:#667085;margin-left:12px;font-size:13px}
.lab{float:right;background:#fff3df;color:#a15c07;border:1px solid #e6c48a;border-radius:999px;padding:3px 12px;font-size:12px;font-weight:700;margin-top:6px}
.card{background:#fff;border:1px solid #e4e7ee;border-radius:14px;padding:18px 20px;margin-bottom:16px}
h2{margin:0 0 8px;font-size:18px;color:#2f3c7e}
h3{margin:16px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.07em;color:#667085}
p{margin:0 0 10px}.desc{color:#475467}
.opts label{display:block;margin:4px 0;cursor:pointer}.opts .row{margin-top:8px}.opts .row label{display:inline-block;margin-right:16px}
.btns{margin-top:14px}
button{font:inherit;border:1px solid #c9cfdd;background:#fff;color:#2f3c7e;border-radius:9px;padding:8px 16px;margin:0 8px 6px 0;cursor:pointer;font-weight:600}
button.primary{background:#2f3c7e;color:#fff;border-color:#2f3c7e}
button:disabled{opacity:.45;cursor:not-allowed}
.msg{color:#b42318;min-height:20px;margin-top:4px;font-size:14px}
.banner{background:#fff3df;border:1px solid #e6c48a;color:#8a5206;border-radius:10px;padding:9px 14px;margin-bottom:14px;font-size:14px}
.banner b{color:#6e4004}
.steps{margin-bottom:14px;overflow:hidden}
.step{float:left;width:16.4%;margin-right:.5%;padding:10px 8px;background:#fff;border:1px solid #e4e7ee;border-radius:10px;text-align:center;min-height:68px;font-size:13px}
.step .n{display:block;font-weight:700;color:#98a2b3;margin-bottom:2px}
.step .d{display:block;color:#667085;font-size:12px;min-height:16px}
.step.active{border-color:#2f3c7e;background:#eef0fa}.step.active .n{color:#2f3c7e}
.step.done{border-color:#9bd3b4;background:#f0faf4}.step.done .n{color:#1a7f4b}
.step.error{border-color:#f0a8a2;background:#fdeceb}.step.error .n{color:#b42318}
.step.skipped{border-style:dashed}
.tabs{margin-bottom:10px;border-bottom:1px solid #e4e7ee}
.tab{display:inline-block;padding:9px 16px;cursor:pointer;color:#667085;font-weight:600;border-bottom:3px solid transparent;margin-bottom:-1px}
.tab.on{color:#2f3c7e;border-bottom-color:#2f3c7e}
.panel{display:none}.panel.on{display:block}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #eef0f4;vertical-align:top}
th{color:#667085;font-weight:600;font-size:13px}
.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;white-space:nowrap}
.ok{background:#e5f5ec;color:#1a7f4b}.bad{background:#fdeceb;color:#b42318}.warn{background:#fff3df;color:#a15c07}.neu{background:#eef0f4;color:#475467}
.log{background:#101828;color:#d0d5dd;border-radius:10px;padding:12px 14px;font:12.5px/1.55 Consolas,Menlo,monospace;max-height:260px;overflow:auto;margin-top:14px}
.log div span{color:#7a869a;margin-right:8px}
pre{margin:0;overflow:auto;background:#f3f4f8;border-radius:10px;padding:12px 14px;font:13px/1.45 Consolas,Menlo,monospace}
.add{color:#1a7f4b}.del{color:#b42318}.hunk{color:#2f3c7e}
code{background:#f3f4f8;border-radius:5px;padding:1px 5px;font-size:13px}
.head{background:#eef0fa;border:1px solid #cfd5ee;border-radius:10px;padding:12px 14px;margin-bottom:14px;color:#1f2a5c}
.proof{background:#f0faf4;border:1px solid #9bd3b4;color:#14653d;border-radius:10px;padding:9px 14px;margin:10px 0;font-weight:600}
.tiles{overflow:hidden;margin-bottom:12px}.tile{float:left;width:19%;margin-right:1%;background:#fff;border:1px solid #e4e7ee;border-radius:10px;padding:10px 12px}
.tile b{display:block;font-size:24px;color:#2f3c7e}.tile span{color:#667085;font-size:12.5px}
iframe{width:100%;height:720px;border:1px solid #e4e7ee;border-radius:12px;background:#fff}
.small{font-size:13px;color:#667085}.foot{color:#98a2b3;font-size:12.5px;margin:20px 0 30px}
ul{margin:4px 0 0 18px;padding:0}
body.dark{background:#12141a;color:#e6e8ee}
body.dark .top{background:#1c1f27}body.dark .logo{color:#ff8a80}body.dark .top{border-bottom-color:#ff8a80}
body.dark .tag,body.dark .small,body.dark .desc,body.dark .step .d,body.dark th,body.dark h3,body.dark .tab,body.dark .foot,body.dark .step .n{color:#98a2b3}
body.dark .card,body.dark .step,body.dark .tile{background:#1c1f27;border-color:#2d323d}
body.dark h2,body.dark .tile b,body.dark .tab.on{color:#8d9bea}body.dark .tab.on{border-bottom-color:#8d9bea}
body.dark .tabs{border-bottom-color:#2d323d}
body.dark th,body.dark td{border-bottom-color:#2a2e38}
body.dark button{background:#1c1f27;color:#aab4f5;border-color:#3a4050}
body.dark button.primary{background:#4a5ac0;color:#fff;border-color:#4a5ac0}
body.dark .step.active{border-color:#8d9bea;background:#222844}body.dark .step.active .n{color:#aab4f5}
body.dark .step.done{border-color:#2d6a47;background:#14271c}body.dark .step.done .n{color:#6ddc9b}
body.dark .step.error{border-color:#7a3a36;background:#3a1b1a}body.dark .step.error .n{color:#ff8a80}
body.dark .ok{background:#17301f;color:#6ddc9b}body.dark .bad{background:#3a1b1a;color:#ff8a80}
body.dark .warn{background:#3a2a12;color:#f5b455}body.dark .neu{background:#2a2e38;color:#c3c9d6}
body.dark .banner,body.dark .lab{background:#3a2a12;color:#f5b455;border-color:#6b4d1c}body.dark .banner b{color:#ffd28a}
body.dark pre,body.dark code{background:#12141a;color:#d7dae2}
body.dark .add{color:#6ddc9b}body.dark .del{color:#ff8a80}body.dark .hunk{color:#8d9bea}
body.dark .head{background:#20263f;border-color:#38406b;color:#cfd6ff}
body.dark .proof{background:#14271c;border-color:#2d6a47;color:#6ddc9b}
body.dark iframe{border-color:#2d323d;background:#14161c}
body.dark .log{background:#0b0d12}
#btnTheme{float:right;margin:2px 10px 0 0;padding:4px 12px;font-size:12px}
</style></head><body>
<div class="top"><div class="wrap"><button id="btnTheme" title="Switch between light and dark">Dark mode</button><span class="lab">LAB MODE &middot; this computer only</span>
<span class="logo">JANUS</span><span class="tag">Joint Autonomous Network Understanding &amp; Security</span></div></div>
<div class="wrap">
<div class="card">
<h2>Demo scenario</h2>
<p class="desc">A small web application contains a SQL-injection flaw. JANUS gathers evidence from several scanners, works out what it means, proposes a fix, and proves the fix in a safe copy: the security check must fail before the change and pass after it, and nothing else may break.</p>
<div class="opts">
<label><input type="checkbox" id="optLive" checked> Include a live scan of the demo web app (it is started on this computer only)</label>
<label><input type="checkbox" id="optExec" checked> Apply the fix in a safe copy and prove it</label>
<div class="row">Reasoning by:
<label><input type="radio" name="model" value="stub" checked> Offline stub (rule-based)</label>
<label><input type="radio" name="model" value="anthropic" id="optClaude"> Claude (needs an API key)</label></div>
</div>
<div class="btns">
<button id="btnRun" class="primary">&#9654; Run demo</button>
<button id="btnBench">Run benchmark (5 apps)</button>
<button id="btnRescan" disabled>Re-scan the fixed app</button>
<button id="btnReset">Reset</button>
<span class="small" id="elapsed"></span>
</div>
<div class="msg" id="msg"></div>
</div>
<div id="banner"></div>
<div class="steps" id="steps"></div>
<div class="tabs" id="tabs">
<span class="tab on" data-tab="live">Live run</span><span class="tab" data-tab="results">Results</span><span class="tab" data-tab="report">Full report</span><span class="tab" data-tab="bench">Benchmark</span>
</div>
<div class="panel on card" id="p-live">
<div id="liveEmpty" class="small">Press <b>Run demo</b> to start. Each finding appears here and updates as JANUS works on it.</div>
<table id="liveTable" style="display:none"><thead><tr><th>Finding</th><th>Found by</th><th>Severity</th><th>Progress</th><th>Outcome</th></tr></thead><tbody id="liveBody"></tbody></table>
<div class="log" id="log" style="display:none"></div>
</div>
<div class="panel card" id="p-results"><div id="results" class="small">Results appear here after a run.</div></div>
<div class="panel" id="p-report"><iframe id="reportFrame" title="JANUS report"></iframe></div>
<div class="panel card" id="p-bench"><div id="bench" class="small">Press <b>Run benchmark</b> to run all five sample apps and measure the results.</div></div>
<div class="foot">Scan data is recorded sample output unless the live scan is switched on. Fixes are only ever applied to a throw-away copy of the demo app. Nothing here can be pointed at another computer.</div>
</div>
<script nonce="__NONCE__">
(function () {
var TOKEN = "__TOKEN__";
var OUT = {
  accepted: ["Fix verified and kept", "ok"], needs_human: ["Needs a human", "warn"],
  escalated: ["No validated fix: needs a human", "bad"], blocked: ["Not applied automatically", "warn"],
  proposed: ["Fix proposed, not validated", "warn"], invalid: ["Model output invalid", "bad"],
  error: ["Analysis failed", "bad"], no_fix: ["No fix proposed", "warn"],
  addressed_pending_rescan: ["Likely addressed: re-scan to confirm", "ok"],
  confirmed_resolved: ["Confirmed resolved by re-scan", "ok"], still_present: ["Still present after the fix", "bad"],
  linked_unresolved: ["Linked to a finding not fixed yet", "warn"]
};
var STAGE = { waiting: "Waiting", reasoning: "Reasoning...", reasoned: "Reasoned", proposed: "Fix proposed",
  baseline: "Testing the unfixed code...", baselined: "Unfixed code tested", applying: "Applying fix in the safe copy...",
  attempt: "Fix checked", done: "Finished" };
var activeTab = "live", resultKey = "", benchKey = "";

function $(id) { return document.getElementById(id); }
function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.appendChild(document.createTextNode(String(text))); return e; }
function clear(n) { while (n.firstChild) { n.removeChild(n.firstChild); } }
function badge(pair) { return el("span", "badge " + pair[1], pair[0]); }
function outBadge(o) { return badge(OUT[o] || [o || "In progress", "neu"]); }
function api(method, path, body, cb) {
  var x = new XMLHttpRequest(); x.open(method, path, true); x.setRequestHeader("X-JANUS-Token", TOKEN);
  if (body) { x.setRequestHeader("Content-Type", "application/json"); }
  x.onreadystatechange = function () { if (x.readyState !== 4) { return; } var d = null;
    try { d = JSON.parse(x.responseText); } catch (e) {} cb(x.status, d); };
  x.send(body ? JSON.stringify(body) : null);
}
function options() { var m = "stub", r = document.getElementsByName("model");
  for (var i = 0; i < r.length; i++) { if (r[i].checked) { m = r[i].value; } }
  return { live: $("optLive").checked, execute: $("optExec").checked, model: m }; }
function setMsg(t) { $("msg").textContent = t || ""; }
function start(path, body) { setMsg(""); api("POST", path, body, function (s, d) {
  if (s >= 400) { setMsg((d && d.error) || "Could not start"); } else { poll(); } }); }

$("btnRun").onclick = function () { start("/api/run", options()); showTab("live"); };
$("btnBench").onclick = function () { var o = options(); start("/api/benchmark", { live: false, execute: true, model: o.model }); showTab("bench"); };
$("btnRescan").onclick = function () { start("/api/rescan", {}); showTab("live"); };
$("btnReset").onclick = function () { api("POST", "/api/reset", {}, function (s, d) {
  if (s >= 400) { setMsg((d && d.error) || "Could not reset"); return; }
  resultKey = ""; benchKey = ""; clear($("results")); $("results").appendChild(document.createTextNode("Results appear here after a run."));
  $("reportFrame").removeAttribute("src"); poll(); }); };


var theme = "light";
function applyTheme(t) { theme = t; document.body.className = t === "dark" ? "dark" : "";
  $("btnTheme").textContent = t === "dark" ? "Light mode" : "Dark mode";
  if ($("reportFrame").getAttribute("src")) { $("reportFrame").src = reportUrl(); } }
function reportUrl() { return "/report?t=" + encodeURIComponent(TOKEN) + "&theme=" + theme + "&v=" + new Date().getTime(); }
(function initTheme() { var saved = null; try { saved = window.localStorage.getItem("janus-theme"); } catch (e) {}
  if (saved !== "dark" && saved !== "light") { saved = (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) ? "dark" : "light"; }
  applyTheme(saved); })();
$("btnTheme").onclick = function () { var next = theme === "dark" ? "light" : "dark";
  try { window.localStorage.setItem("janus-theme", next); } catch (e) {} applyTheme(next); };

var tabs = $("tabs").getElementsByTagName("span");
for (var t = 0; t < tabs.length; t++) { tabs[t].onclick = (function (n) { return function () { showTab(n); }; })(tabs[t].getAttribute("data-tab")); }
function showTab(name) { activeTab = name;
  for (var i = 0; i < tabs.length; i++) { tabs[i].className = "tab" + (tabs[i].getAttribute("data-tab") === name ? " on" : ""); }
  var names = ["live", "results", "report", "bench"];
  for (var j = 0; j < names.length; j++) { $("p-" + names[j]).className = "panel" + (names[j] === "report" ? "" : " card") + (names[j] === name ? " on" : ""); } }

function renderSteps(steps) { var box = $("steps"); clear(box);
  for (var i = 0; i < steps.length; i++) { var s = steps[i], d = el("div", "step " + s.state);
    var mark = s.state === "done" ? "\u2713 " : (s.state === "error" ? "\u2717 " : "");
    d.appendChild(el("span", "n", mark + s.label)); d.appendChild(el("span", "d", s.state === "active" && !s.detail ? "working..." : s.detail)); box.appendChild(d); }
  var w = steps.length ? Math.floor(1000 / steps.length) / 10 - 0.6 : 16; var kids = box.childNodes;
  for (var k = 0; k < kids.length; k++) { kids[k].style.width = w + "%"; } }

function renderBanner(st) { var b = $("banner"); clear(b);
  if (!st.labels || !st.labels.model) { return; }
  var d = el("div", "banner"); d.appendChild(el("b", null, "Reasoning: ")); d.appendChild(document.createTextNode(st.labels.model + ".  "));
  d.appendChild(el("b", null, "Scan data: ")); d.appendChild(document.createTextNode(st.labels.scan + "."));
  if (st.labels.model.indexOf("stub") >= 0) { d.appendChild(document.createTextNode("  The stub only recognises a few known patterns, so results show the pipeline works, not AI quality.")); }
  b.appendChild(d); }

function renderLive(st) { var any = st.findings.length > 0 || st.log.length > 0;
  $("liveEmpty").style.display = any ? "none" : "block"; $("liveTable").style.display = st.findings.length ? "table" : "none";
  var body = $("liveBody"); clear(body);
  for (var i = 0; i < st.findings.length; i++) { var f = st.findings[i], tr = el("tr");
    var c1 = el("td"); c1.appendChild(el("b", null, f.title || f.id));
    if (f.linked) { c1.appendChild(el("div", "small", "+" + f.linked + " web finding" + (f.linked > 1 ? "s" : "") + " tied to this code")); }
    tr.appendChild(c1); tr.appendChild(el("td", null, (f.sources || []).join(", "))); 
    var c3 = el("td"); if (f.severity) { c3.appendChild(el("span", "badge neu", f.severity)); } tr.appendChild(c3);
    var c4 = el("td", null, STAGE[f.stage] || f.stage || ""); if (f.risk) { c4.appendChild(el("div", "small", "risk: " + f.risk)); }
    if (f.before && f.after) { var sec = null, sa = null; for (var q = 0; q < f.before.length; q++) { if (f.before[q].name === "security_retest") { sec = f.before[q].passed; } }
      for (var r = 0; r < f.after.length; r++) { if (f.after[r].name === "security_retest") { sa = f.after[r].passed; } }
      if (sec !== null && sa !== null) { c4.appendChild(el("div", "small", "security check: " + (sec ? "PASS" : "FAIL") + " \u2192 " + (sa ? "PASS" : "FAIL"))); } }
    tr.appendChild(c4); var c5 = el("td"); if (f.outcome) { c5.appendChild(outBadge(f.outcome)); } tr.appendChild(c5); body.appendChild(tr); }
  var lg = $("log"); lg.style.display = st.log.length ? "block" : "none"; clear(lg);
  for (var j = 0; j < st.log.length; j++) { var line = el("div"); line.appendChild(el("span", null, st.log[j].t + "s")); line.appendChild(document.createTextNode(st.log[j].msg)); lg.appendChild(line); }
  lg.scrollTop = lg.scrollHeight; }

function checkTable(before, after) { var names = [], seen = {}, i;
  var all = (after || []).concat(before || []); for (i = 0; i < all.length; i++) { if (!seen[all[i].name]) { seen[all[i].name] = 1; names.push(all[i].name); } }
  var b = {}, a = {}; for (i = 0; i < (before || []).length; i++) { b[before[i].name] = before[i].passed; }
  for (i = 0; i < (after || []).length; i++) { a[after[i].name] = after[i].passed; }
  var t = el("table"), h = el("tr"); h.appendChild(el("th", null, "Check")); h.appendChild(el("th", null, "Before (unfixed)")); h.appendChild(el("th", null, "After (fixed)")); t.appendChild(h);
  function cell(v) { var td = el("td"); if (v === undefined) { td.appendChild(el("span", "small", "n/a")); } else { td.appendChild(el("span", "badge " + (v ? "ok" : "bad"), v ? "PASS" : "FAIL")); } return td; }
  for (i = 0; i < names.length; i++) { var tr = el("tr"); tr.appendChild(el("td", null, names[i])); tr.appendChild(cell(b[names[i]])); tr.appendChild(cell(a[names[i]])); t.appendChild(tr); }
  return t; }

function diffBlock(diff) { var pre = el("pre"), lines = diff.split("\n");
  for (var i = 0; i < lines.length; i++) { var L = lines[i], cls = "";
    if (L.indexOf("+") === 0 && L.indexOf("+++") !== 0) { cls = "add"; } else if (L.indexOf("-") === 0 && L.indexOf("---") !== 0) { cls = "del"; } else if (L.indexOf("@@") === 0) { cls = "hunk"; }
    var s = el("span", cls, L); pre.appendChild(s); pre.appendChild(document.createTextNode("\n")); }
  return pre; }

function renderResults(res) { var box = $("results"); clear(box); box.className = "";
  if (!res || !res.findings || !res.findings.length) { box.className = "small"; box.appendChild(document.createTextNode("No results yet.")); return; }
  var acc = 0, need = 0, linked = 0, i, f;
  for (i = 0; i < res.findings.length; i++) { f = res.findings[i]; if (f.outcome === "accepted") { acc++; } else { need++; } linked += f.linked.length; }
  var head = el("div", "head"); head.appendChild(document.createTextNode(res.total + " findings were collected. " + res.findings.length +
    " were analysed on their own and " + linked + " web findings were tied to the code finding they come from. " + acc + " fixed and proven, " + need + " need a person."));
  if (res.rescan) { head.appendChild(el("div", null, "Re-scan of the fixed app: " + res.rescan.resolved + " web findings gone, " + res.rescan.still_present + " still present.")); }
  box.appendChild(head);
  for (i = 0; i < res.findings.length; i++) { f = res.findings[i]; var card = el("div", "card");
    var top = el("div"); top.appendChild(el("h2", null, f.title)); top.appendChild(outBadge(f.outcome)); card.appendChild(top);
    card.appendChild(el("div", "small", "Found by " + (f.sources || []).join(", ") + "  |  severity " + f.severity + "  |  " + (f.location || "")));
    if (f.root_cause) { card.appendChild(el("h3", null, "What is wrong")); card.appendChild(el("p", null, f.root_cause));
      if (f.rationale && f.rationale.length) { var ul = el("ul"); for (var k = 0; k < f.rationale.length; k++) { var li = el("li", null, f.rationale[k].claim + " "); li.appendChild(el("code", null, f.rationale[k].evidence_ids.join(", "))); ul.appendChild(li); } card.appendChild(ul); } }
    if (f.before.length || f.after.length) { card.appendChild(el("h3", null, "Proof: checks before and after the fix")); card.appendChild(checkTable(f.before, f.after));
      var sb = null, sa = null, m; for (m = 0; m < f.before.length; m++) { if (f.before[m].name === "security_retest") { sb = f.before[m].passed; } }
      for (m = 0; m < f.after.length; m++) { if (f.after[m].name === "security_retest") { sa = f.after[m].passed; } }
      if (sb === false && sa === true) { card.appendChild(el("div", "proof", "Fix proven: the security check failed on the original code and passes on the fixed code.")); } }
    if (f.diff) { card.appendChild(el("h3", null, "The change JANUS made")); card.appendChild(diffBlock(f.diff)); }
    if (f.linked && f.linked.length) { card.appendChild(el("h3", null, "Also seen by dynamic testing (same code path)"));
      var lt = el("table"), lh = el("tr"); lh.appendChild(el("th", null, "Type")); lh.appendChild(el("th", null, "Found by")); lh.appendChild(el("th", null, "Where")); lh.appendChild(el("th", null, "Status")); lt.appendChild(lh);
      for (var n = 0; n < f.linked.length; n++) { var L = f.linked[n], lr = el("tr"); lr.appendChild(el("td", null, L.type)); lr.appendChild(el("td", null, (L.sources || []).join(", ")));
        var wc = el("td"); wc.appendChild(el("code", null, L.location || "")); lr.appendChild(wc); var sc = el("td"); sc.appendChild(outBadge(L.outcome)); lr.appendChild(sc); lt.appendChild(lr); }
      card.appendChild(lt); }
    box.appendChild(card); } }

function renderBench(b) { var box = $("bench"); clear(box); box.className = "";
  if (!b || !b.rows || !b.rows.length) { box.className = "small"; box.appendChild(document.createTextNode("Press Run benchmark to run all five sample apps and measure the results.")); return; }
  if (b.aggregate) { var a = b.aggregate, tiles = el("div", "tiles"), items = [[a.accepted + " of " + a.samples, "fixed and proven"], [a.confirmed_fixes, "confirmed fixes (check failed, then passed)"],
    [a.regression_pass_after_pct + "%", "regression checks passing"], [a.avg_attempts_when_executed, "avg attempts per fix"], [a.avg_seconds_per_finding + " s", "avg time per finding"]];
    for (var i = 0; i < items.length; i++) { var t = el("div", "tile"); t.appendChild(el("b", null, items[i][0])); t.appendChild(el("span", null, items[i][1])); tiles.appendChild(t); } box.appendChild(tiles); }
  var tb = el("table"), h = el("tr"), cols = ["App", "Weakness", "Outcome", "Attempts", "Security check", "Regression", "Seconds"];
  for (var c = 0; c < cols.length; c++) { h.appendChild(el("th", null, cols[c])); } tb.appendChild(h);
  function pf(v) { return v === null || v === undefined ? "n/a" : (v ? "PASS" : "FAIL"); }
  for (var r = 0; r < b.rows.length; r++) { var w = b.rows[r], tr = el("tr"); tr.appendChild(el("td", null, w.sample)); tr.appendChild(el("td", null, w.cwe)); var oc = el("td"); oc.appendChild(outBadge(w.outcome)); tr.appendChild(oc);
    tr.appendChild(el("td", null, w.attempts)); tr.appendChild(el("td", null, pf(w.security_before) + " \u2192 " + pf(w.security_after))); tr.appendChild(el("td", null, pf(w.regression_before) + " \u2192 " + pf(w.regression_after))); tr.appendChild(el("td", null, w.seconds)); tb.appendChild(tr); }
  box.appendChild(tb); box.appendChild(el("p", "small", "The offline stub only knows four of these five weaknesses on purpose, so one ends as 'needs a human'. These numbers show the pipeline works end to end; they are not a measure of AI quality."));
}

function loadResult(st) { api("GET", "/api/result", null, function (s, d) { if (s === 200) { renderResults(d); } });
  $("reportFrame").src = reportUrl(); }

function render(st) {
  var running = st.status === "running";
  renderSteps(st.steps); renderBanner(st); renderLive(st);
  $("btnRun").disabled = running; $("btnBench").disabled = running; $("btnReset").disabled = running; $("btnRescan").disabled = running || !st.can_rescan;
  $("optClaude").disabled = !(st.llm && st.llm.anthropic); if ($("optClaude").disabled && $("optClaude").checked) { document.getElementsByName("model")[0].checked = true; }
  $("elapsed").textContent = st.status === "idle" ? "" : (running ? "running " : "finished in ") + st.elapsed + " s";
  if (st.status === "error") { setMsg("Run failed: " + st.error); }
  var key = st.result_ready + "|" + st.status + "|" + (st.rescan ? st.rescan.resolved + "/" + st.rescan.still_present : "") + "|" + st.kind;
  if (st.result_ready && st.status !== "running" && key !== resultKey) { resultKey = key; loadResult(st); }
  if (!st.result_ready && resultKey) { resultKey = ""; }
  var bk = st.benchmark ? st.benchmark.rows.length + "|" + (st.benchmark.aggregate ? 1 : 0) : "";
  if (bk !== benchKey) { benchKey = bk; renderBench(st.benchmark); }
}
function poll() { api("GET", "/api/state", null, function (s, d) { if (s === 200 && d) { render(d); } }); }
poll(); setInterval(poll, 700);
})();
</script></body></html>'''


def render_page(token: str, nonce: str) -> str:
    return _TEMPLATE.replace("__TOKEN__", token).replace("__NONCE__", nonce)
