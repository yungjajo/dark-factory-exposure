"""The operations dashboard: one static page, one script, one stylesheet, all served by the
service itself (nothing is loaded from any other host).  The script keeps the token in memory
only and renders with ``textContent``."""


class Asset(str):
    ctype = "text/plain"


def _asset(ctype, text):
    a = Asset(text)
    a.ctype = ctype
    return a


HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure &mdash; operations dashboard</title>
<link rel="stylesheet" href="/dashboard.css">
</head>
<body>
<header class="top">
  <h1>Exposure</h1>
  <p class="sub">Operations dashboard</p>
</header>
<main>
  <section class="panel" aria-labelledby="access-h">
    <h2 id="access-h">Access</h2>
    <form id="access" class="row" autocomplete="off" onsubmit="return false">
      <div class="field">
        <label for="token">Ops token</label>
        <input id="token" data-testid="dashboard-token" type="password" autocomplete="off"
               spellcheck="false" autocapitalize="off">
      </div>
      <div class="field">
        <label for="eco">Ecosystem</label>
        <select id="eco" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="crane">crane</option>
          <option value="heron">heron</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
        </select>
      </div>
      <div class="buttons">
        <button type="button" id="open" class="primary" data-testid="dashboard-open">Open</button>
        <button type="button" id="refresh" data-testid="dashboard-refresh">Refresh</button>
      </div>
    </form>
    <p id="error" class="error" role="alert" data-testid="dashboard-error" hidden></p>
  </section>

  <div id="fleet" hidden>
    <section class="panel" aria-labelledby="sum-h">
      <h2 id="sum-h">Fleet summary</h2>
      <dl class="cards">
        <div class="card"><dt>Day</dt><dd data-testid="summary-day">0</dd></div>
        <div class="card"><dt>Open exposures</dt><dd data-testid="summary-open-exposures">0</dd></div>
        <div class="card"><dt>Overdue</dt><dd data-testid="summary-overdue">0</dd></div>
        <div class="card"><dt>Exploited, open</dt><dd data-testid="summary-exploited-open">0</dd></div>
        <div class="card"><dt>Risk</dt><dd data-testid="summary-risk">0</dd></div>
      </dl>
    </section>
    <section class="panel" aria-labelledby="exp-h">
      <h2 id="exp-h">Exposures <span id="exp-note" class="note"></span></h2>
      <div class="listhead" aria-hidden="true">
        <span>Deployment / advisory</span><span>Package</span><span>Version</span>
        <span>Fix by</span><span>State</span>
      </div>
      <div id="exposures" data-testid="exposures" role="list" aria-live="polite"></div>
      <p id="empty" class="note" hidden>No open exposures.</p>
    </section>
  </div>
</main>
<script src="/dashboard.js"></script>
</body>
</html>
"""

CSS = """
:root { color-scheme: light dark; --bg:#f6f7f9; --fg:#14181f; --muted:#4a5565; --panel:#fff;
  --line:#c9d0da; --accent:#0b57d0; --open:#14532d; --overdue:#92400e; --exploited:#991b1b;
  --err:#991b1b; --errbg:#fdecec; }
@media (prefers-color-scheme: dark) { :root { --bg:#10141a; --fg:#e8ecf2; --muted:#a9b3c2;
  --panel:#18202b; --line:#364152; --accent:#8ab4f8; --open:#86efac; --overdue:#fcd34d;
  --exploited:#fca5a5; --err:#fecaca; --errbg:#3b1717; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font:16px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
.top { padding:1rem 1.25rem .25rem; max-width:72rem; margin:0 auto; }
.top h1 { margin:0; font-size:1.5rem; }
.sub { margin:.1rem 0 0; color:var(--muted); }
main { max-width:72rem; margin:0 auto; padding:0 1.25rem 2rem; }
.panel { background:var(--panel); border:1px solid var(--line); border-radius:.5rem;
  padding:1rem; margin-top:1rem; }
.panel h2 { margin:0 0 .75rem; font-size:1.1rem; }
.row { display:flex; flex-wrap:wrap; gap:.75rem 1rem; align-items:flex-end; }
.field { display:flex; flex-direction:column; gap:.25rem; min-width:12rem; flex:1 1 14rem; }
label { font-size:.9rem; color:var(--muted); }
input, select, button { font:inherit; color:inherit; min-height:2.5rem; padding:.4rem .6rem;
  border:1px solid var(--line); border-radius:.35rem; background:var(--panel); }
button { cursor:pointer; padding:.4rem 1rem; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
@media (prefers-color-scheme: dark) { button.primary { color:#10141a; } }
button:hover { filter:brightness(.95); }
button:disabled { opacity:.6; cursor:progress; }
:focus-visible { outline:3px solid var(--accent); outline-offset:2px; }
.buttons { display:flex; gap:.5rem; }
.error { margin:.75rem 0 0; padding:.6rem .8rem; border-radius:.35rem; background:var(--errbg);
  color:var(--err); border:1px solid var(--err); font-weight:600; }
.cards { display:grid; grid-template-columns:repeat(auto-fit, minmax(9rem, 1fr)); gap:.75rem;
  margin:0; }
.card { border:1px solid var(--line); border-radius:.4rem; padding:.6rem .8rem; }
.card dt { color:var(--muted); font-size:.85rem; }
.card dd { margin:.1rem 0 0; font-size:1.6rem; font-weight:700; font-variant-numeric:tabular-nums;
  overflow-wrap:anywhere; }
.listhead, .xrow { display:grid; grid-template-columns:minmax(10rem,2fr) 1.2fr 1fr .8fr .9fr;
  gap:.5rem; align-items:baseline; padding:.45rem .25rem; }
.listhead { color:var(--muted); font-size:.85rem; border-bottom:2px solid var(--line); }
.xrow { border-bottom:1px solid var(--line); overflow-wrap:anywhere; }
#exposures { min-height:2.5rem; }
.xrow .state { font-weight:700; }
.state[data-state="open"] { color:var(--open); }
.state[data-state="overdue"] { color:var(--overdue); }
.state[data-state="exploited"] { color:var(--exploited); }
.note { color:var(--muted); font-weight:400; font-size:.9rem; }
@media (max-width: 640px) {
  .listhead { display:none; }
  .xrow { grid-template-columns:1fr 1fr; }
  .xrow > :first-child { grid-column:1 / -1; font-weight:600; }
  .buttons { width:100%; } .buttons button { flex:1; }
}
"""

JS = r"""
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var tokenEl = $("token"), ecoEl = $("eco"), errEl = $("error"), fleetEl = $("fleet");
  var openBtn = $("open"), refreshBtn = $("refresh"), listEl = $("exposures");
  var emptyEl = $("empty"), noteEl = $("exp-note");
  var opened = false, seq = 0;

  // Integers keep their exact text: numbers are quoted before parsing and unquoted when shown.
  var NUM = /"(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/g;
  function parseExact(text) {
    return JSON.parse(text.replace(NUM, function (m) {
      return m.charAt(0) === '"' ? m : '"@@' + m + '"';
    }));
  }
  function num(v) { return typeof v === "string" && v.indexOf("@@") === 0 ? v.slice(2) : String(v); }

  function showError(message) {
    opened = false;
    fleetEl.hidden = true;
    listEl.textContent = "";
    errEl.textContent = message;
    errEl.hidden = false;
  }
  function clearError() { errEl.textContent = ""; errEl.hidden = true; }

  function get(path, token) {
    return fetch(path, { headers: { "Authorization": "Bearer " + token }, cache: "no-store" })
      .then(function (r) {
        return r.text().then(function (t) { return { status: r.status, text: t }; });
      });
  }

  function setText(testid, value) {
    var el = document.querySelector('[data-testid="' + testid + '"]');
    el.textContent = value;
  }

  function cell(cls, testid, text) {
    var s = document.createElement("span");
    if (cls) s.className = cls;
    s.setAttribute("data-testid", testid);
    s.textContent = text;
    return s;
  }

  function render(summary, expo) {
    setText("summary-day", num(summary.day));
    setText("summary-open-exposures", num(summary.open_exposures));
    setText("summary-overdue", num(summary.overdue));
    setText("summary-exploited-open", num(summary.exploited_open));
    setText("summary-risk", num(summary.risk));
    var frag = document.createDocumentFragment();
    expo.exposures.slice(0, 50).forEach(function (x) {
      var id = "exposure-" + x.deployment_id + "/" + x.advisory_id;
      var row = document.createElement("div");
      row.className = "xrow";
      row.setAttribute("role", "listitem");
      row.setAttribute("data-testid", id);
      var state = x.exploited ? "exploited" : (x.overdue ? "overdue" : "open");
      var name = document.createElement("span");
      name.textContent = x.deployment_id + " / " + x.advisory_id;
      row.appendChild(name);
      row.appendChild(cell("", id + "-package", x.ecosystem + " " + x.package));
      row.appendChild(cell("", id + "-version", x.version));
      row.appendChild(cell("", id + "-due", num(x.fix_by)));
      var st = cell("state", id + "-state", state);
      st.setAttribute("data-state", state);
      row.appendChild(st);
      frag.appendChild(row);
    });
    listEl.textContent = "";
    listEl.appendChild(frag);
    emptyEl.hidden = expo.exposures.length > 0;
    noteEl.textContent = expo.has_more || expo.exposures.length > 50
      ? "(first 50 shown)" : "";
    fleetEl.hidden = false;
    opened = true;
  }

  function load() {
    var token = tokenEl.value, mine = ++seq;
    if (!token) { showError("Enter the ops token."); return; }
    var eco = ecoEl.value;
    var q = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");
    openBtn.disabled = refreshBtn.disabled = true;
    Promise.all([get("/summary", token), get(q, token)]).then(function (res) {
      if (mine !== seq) return;                       // a newer request owns the page
      var bad = res[0].status !== 200 ? res[0] : (res[1].status !== 200 ? res[1] : null);
      if (bad) {
        showError(bad.status === 401 || bad.status === 403
          ? "That token is not the ops token."
          : "The fleet could not be read (HTTP " + bad.status + ").");
        return;
      }
      clearError();
      render(parseExact(res[0].text), parseExact(res[1].text));
    }, function () {
      if (mine === seq) showError("The service could not be reached.");
    }).then(function () {
      if (mine === seq) openBtn.disabled = refreshBtn.disabled = false;
    });
  }

  openBtn.addEventListener("click", load);
  refreshBtn.addEventListener("click", function () { if (opened) load(); });
  ecoEl.addEventListener("change", function () { if (opened) load(); });
  tokenEl.addEventListener("keydown", function (e) { if (e.key === "Enter") load(); });
})();
"""

_ASSETS = {
    "dashboard": _asset("text/html; charset=utf-8", HTML),
    "dashboard_js": _asset("text/javascript; charset=utf-8", JS),
    "dashboard_css": _asset("text/css; charset=utf-8", CSS),
}


def asset(name):
    return _ASSETS[name]
