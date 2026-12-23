"""Browser UI for the replay (lab only, binds to 127.0.0.1).

Serves a single page that runs a Pass-the-Hash scenario twice — once with no
defence, once with the selected defence — and shows the two event logs side by
side with the first differing step highlighted and explained.

- ``GET /``                      -> the HTML page
- ``GET /api/replay?...``        -> JSON: both logs, the diff, the defence list
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ad_replay import scenario


def build_payload(seed: int, baseline: str, variant: str) -> dict:
    """Run the scenario under two defences and return a JSON-able result."""
    scen = scenario.PassTheHashScenario(seed=seed)
    log_a, log_b, diff = scenario.replay(scen, baseline, variant)
    return {
        "seed": seed,
        "baseline": {
            "defence": baseline,
            "label": scenario.DEFENCE_LABELS[baseline],
            "events": log_a.to_list(),
        },
        "variant": {
            "defence": variant,
            "label": scenario.DEFENCE_LABELS[variant],
            "events": log_b.to_list(),
        },
        "difference": None
        if diff is None
        else {
            "number": diff.number,
            "step": diff.step,
            "a_outcome": diff.a_outcome,
            "b_outcome": diff.b_outcome,
            "a_summary": diff.a_summary,
            "b_summary": diff.b_summary,
        },
        "defences": [
            {"name": name, "label": scenario.DEFENCE_LABELS[name]}
            for name in scenario.DEFENCES
        ],
    }


def make_web_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    if host != "127.0.0.1":
        raise ValueError("AD Replay binds to 127.0.0.1 only")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args) -> None:
            pass

        def _body(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                self._body(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
                return
            if parsed.path == "/api/replay":
                q = parse_qs(parsed.query)
                seed = int(q.get("seed", ["1337"])[0])
                baseline = q.get("baseline", ["none"])[0]
                variant = q.get("variant", ["protected_users"])[0]
                try:
                    payload = build_payload(seed, baseline, variant)
                except ValueError as exc:
                    self._body(400, json.dumps({"error": str(exc)}).encode(), "application/json")
                    return
                self._body(200, json.dumps(payload).encode(), "application/json")
                return
            self._body(404, b"not found", "text/plain")

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    srv = make_web_server(port=8800)
    port = srv.server_address[1]
    print(f"AD Replay UI on http://127.0.0.1:{port}  (lab only — open in a browser)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AD Replay — Pass the Hash</title>
<style>
  :root {
    --bg: #0e1116; --panel: #161b22; --line: #273040; --fg: #e6edf3;
    --muted: #8b949e; --ok: #3fb950; --bad: #f85149; --warn: #d29922;
    --accent: #58a6ff;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--fg);
    font: 15px/1.5 ui-monospace, "Cascadia Code", Consolas, monospace;
  }
  header { padding: 20px 24px; border-bottom: 1px solid var(--line); }
  h1 { margin: 0; font-size: 20px; }
  .sub { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .controls {
    display: flex; gap: 16px; align-items: flex-end; flex-wrap: wrap;
    padding: 16px 24px; border-bottom: 1px solid var(--line);
  }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  select, input, button {
    background: var(--panel); color: var(--fg); border: 1px solid var(--line);
    border-radius: 6px; padding: 8px 10px; font: inherit;
  }
  button { background: var(--accent); color: #05101f; border: none; cursor: pointer; font-weight: 600; }
  button:hover { filter: brightness(1.1); }
  .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; padding: 24px; }
  .col h2 { font-size: 14px; color: var(--muted); font-weight: 600; margin: 0 0 10px; }
  .ev {
    border: 1px solid var(--line); border-radius: 8px; background: var(--panel);
    padding: 10px 12px; margin-bottom: 8px; display: flex; gap: 10px; align-items: baseline;
  }
  .ev.diff { outline: 2px solid var(--warn); }
  .num { color: var(--muted); min-width: 18px; }
  .body { flex: 1; }
  .badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--line); }
  .b-ACCEPT { color: var(--ok); border-color: var(--ok); }
  .b-REJECT, .b-REFUSED { color: var(--bad); border-color: var(--bad); }
  .b-ok { color: var(--muted); }
  .detail { color: var(--muted); font-size: 12px; margin-top: 2px; word-break: break-all; }
  .banner {
    margin: 0 24px 24px; padding: 14px 16px; border-radius: 8px;
    border: 1px solid var(--line); background: var(--panel);
  }
  .banner.change { border-color: var(--warn); }
  .banner.same { border-color: var(--ok); }
  .k { color: var(--accent); }
</style>
</head>
<body>
<header>
  <h1>AD Replay — Pass the Hash</h1>
  <div class="sub">Run the same attack twice, change one defence, see where and why the outcome changes. Lab only · 127.0.0.1.</div>
</header>
<div class="controls">
  <div>
    <label for="variant">Defence to apply</label>
    <select id="variant"></select>
  </div>
  <div>
    <label for="seed">Seed</label>
    <input id="seed" type="number" value="1337" style="width:110px" />
  </div>
  <button id="run">Re-run</button>
</div>
<div class="banner" id="banner"></div>
<div class="cols">
  <div class="col"><h2 id="titleA">A: baseline</h2><div id="logA"></div></div>
  <div class="col"><h2 id="titleB">B: with defence</h2><div id="logB"></div></div>
</div>
<script>
function badge(outcome) {
  return '<span class="badge b-' + outcome + '">' + outcome + '</span>';
}
function renderLog(el, events, diffNumber) {
  el.innerHTML = events.map(function (e) {
    var cls = 'ev' + (e.number === diffNumber ? ' diff' : '');
    var det = '';
    var keys = Object.keys(e.detail || {});
    if (keys.length) {
      det = '<div class="detail">' + keys.map(function (k) {
        return k + ': ' + e.detail[k];
      }).join(' · ') + '</div>';
    }
    return '<div class="' + cls + '"><span class="num">' + e.number + '</span>'
      + '<div class="body">' + e.summary + det + '</div>' + badge(e.outcome) + '</div>';
  }).join('');
}
function renderBanner(d) {
  var b = document.getElementById('banner');
  if (!d.difference) {
    b.className = 'banner same';
    b.innerHTML = 'No difference. Defence <span class="k">' + d.variant.label
      + '</span> did <b>not</b> change the outcome — the attack still '
      + d.baseline.events[d.baseline.events.length - 1].outcome + 'S. '
      + '(This is the point of a "just make the password longer" defence against Pass-the-Hash.)';
    return;
  }
  var diff = d.difference;
  b.className = 'banner change';
  b.innerHTML = 'First difference at step <span class="k">#' + diff.number + '</span> ('
    + diff.step + '): baseline ' + badge(diff.a_outcome || 'none') + ' vs defence '
    + badge(diff.b_outcome || 'none') + '. Because only <span class="k">' + d.variant.label
    + '</span> changed, that is the cause.';
}
async function run() {
  var variant = document.getElementById('variant').value;
  var seed = document.getElementById('seed').value || '1337';
  var res = await fetch('/api/replay?seed=' + seed + '&baseline=none&variant=' + variant);
  var d = await res.json();
  document.getElementById('titleA').textContent = 'A: ' + d.baseline.label;
  document.getElementById('titleB').textContent = 'B: ' + d.variant.label;
  var diffNum = d.difference ? d.difference.number : -1;
  renderLog(document.getElementById('logA'), d.baseline.events, diffNum);
  renderLog(document.getElementById('logB'), d.variant.events, diffNum);
  renderBanner(d);
}
async function init() {
  var res = await fetch('/api/replay?seed=1337&baseline=none&variant=protected_users');
  var d = await res.json();
  var sel = document.getElementById('variant');
  sel.innerHTML = d.defences.filter(function (x) { return x.name !== 'none'; })
    .map(function (x) { return '<option value="' + x.name + '">' + x.label + '</option>'; })
    .join('');
  sel.value = 'protected_users';
  document.getElementById('run').addEventListener('click', run);
  run();
}
init();
</script>
</body>
</html>
"""
