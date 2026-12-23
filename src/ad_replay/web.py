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

from ad_replay import scenario, server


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
                baseline = q.get("baseline", ["none"])[0]
                variant = q.get("variant", ["protected_users"])[0]
                try:
                    seed = int(q.get("seed", ["1337"])[0])
                    payload = build_payload(seed, baseline, variant)
                except ValueError as exc:
                    self._body(400, json.dumps({"error": str(exc)}).encode(), "application/json")
                    return
                self._body(200, json.dumps(payload).encode(), "application/json")
                return
            self._body(404, b"not found", "text/plain")

    return server.LabServer((host, port), Handler)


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
<title>AD Replay — where the attack diverges</title>
<style>
  :root {
    --bg: #0c1416; --surface: #10191c; --surface2: #15242a; --line: #223338;
    --spine: #2b4249; --fg: #ece9df; --muted: #86a0a4; --faint: #5f787c;
    --alarm: #f0a33a; --alarm-ink: #1a1205; --safe: #45d3bd; --safe-ink: #04201c;
  }
  * { box-sizing: border-box; }
  html { color-scheme: dark; }
  body {
    margin: 0; background:
      radial-gradient(1200px 600px at 70% -10%, #122226 0%, transparent 60%), var(--bg);
    color: var(--fg);
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .mono { font-family: ui-monospace, "Cascadia Code", "SF Mono", Consolas, monospace; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 0 24px 80px; }

  header { padding: 40px 0 20px; }
  h1 { margin: 0; font-size: 30px; font-weight: 650; letter-spacing: -0.02em; }
  h1 .thin { color: var(--muted); font-weight: 350; }
  .lede { color: var(--muted); max-width: 62ch; margin: 10px 0 0; font-size: 15px; }
  .lede b { color: var(--fg); font-weight: 600; }

  .panel {
    display: flex; gap: 20px; align-items: flex-end; flex-wrap: wrap;
    padding: 18px 20px; margin: 24px 0 8px;
    background: var(--surface); border: 1px solid var(--line); border-radius: 14px;
  }
  .field { display: flex; flex-direction: column; gap: 6px; }
  .field > span { font-size: 12px; color: var(--muted); }
  select, input {
    background: var(--surface2); color: var(--fg); border: 1px solid var(--line);
    border-radius: 8px; padding: 9px 11px; font: inherit; min-width: 220px;
  }
  input[type=number] { min-width: 96px; }
  select:focus, input:focus, button:focus-visible { outline: 2px solid var(--safe); outline-offset: 1px; }
  button {
    margin-left: auto; align-self: flex-end;
    background: var(--fg); color: #0b1113; border: none; cursor: pointer;
    border-radius: 8px; padding: 10px 20px; font: inherit; font-weight: 650;
  }
  button:hover { background: #fff; }
  button:disabled { opacity: .5; cursor: progress; }

  .verdict {
    margin: 22px 0; padding: 16px 18px; border-radius: 12px;
    border: 1px solid var(--line); background: var(--surface);
    display: flex; gap: 14px; align-items: flex-start;
  }
  .verdict .mark { font-size: 22px; line-height: 1.2; }
  .verdict.change { border-color: color-mix(in srgb, var(--alarm) 55%, var(--line)); background: #1a1710; }
  .verdict.same { border-color: color-mix(in srgb, var(--safe) 45%, var(--line)); background: #0e1d1c; }
  .verdict h2 { margin: 0 0 2px; font-size: 16px; }
  .verdict p { margin: 0; color: var(--muted); font-size: 14px; }
  .verdict .where { color: var(--fg); }

  .heads { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 6px 2px 0; }
  .heads div { font-size: 12px; letter-spacing: .04em; color: var(--muted); }
  .heads .b { text-align: right; }

  .timeline { position: relative; margin-top: 10px; }
  .row { position: relative; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 8px 0; }
  .node {
    background: var(--surface); border: 1px solid var(--line); border-radius: 10px;
    padding: 11px 13px 11px 40px; position: relative;
  }
  .node .n {
    position: absolute; left: 10px; top: 11px; width: 20px; height: 20px;
    border-radius: 50%; background: var(--surface2); border: 1px solid var(--spine);
    color: var(--muted); font-size: 11px; display: grid; place-items: center;
  }
  .node .sum { font-size: 14px; }
  .node .det { color: var(--faint); font-size: 12px; margin-top: 3px; word-break: break-all; }
  .node .det b { color: var(--muted); font-weight: 500; }

  /* a shared step spans both lanes: the two runs are still identical here */
  .row.shared .node { grid-column: 1 / -1; background: #0e1619; border-style: dashed; }
  .row.shared .n { background: #0e1619; }

  .chip { float: right; margin-left: 10px; font-size: 11px; padding: 3px 9px; border-radius: 999px; border: 1px solid var(--line); color: var(--muted); }
  .chip.alarm { background: var(--alarm); color: var(--alarm-ink); border-color: var(--alarm); font-weight: 700; }
  .chip.safe { background: var(--safe); color: var(--safe-ink); border-color: var(--safe); font-weight: 700; }

  /* the fork: the one row where the two runs split */
  .fork { margin: 18px 0 10px; }
  .fork .node { border-color: color-mix(in srgb, var(--alarm) 60%, var(--line)); box-shadow: 0 0 0 1px color-mix(in srgb, var(--alarm) 30%, transparent); }
  .forkmark {
    grid-column: 1 / -1; display: flex; align-items: center; gap: 10px;
    color: var(--alarm); font-size: 13px; margin: 2px 0 -2px;
  }
  .forkmark::before, .forkmark::after { content: ""; height: 1px; flex: 1; background: linear-gradient(90deg, transparent, var(--alarm), transparent); opacity: .5; }

  .state { padding: 40px; text-align: center; color: var(--muted); }
  .state.err { color: var(--alarm); }
  footer { margin-top: 40px; color: var(--faint); font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AD&nbsp;Replay <span class="thin">— where the attack diverges</span></h1>
    <p class="lede">The same Pass-the-Hash attack, run twice. The two timelines are
      <b>identical</b> until one defence changes something — and then they
      <b>fork</b>. Find the fork, and you have found what the defence did.
      <span class="mono" style="color:var(--faint)">lab · 127.0.0.1</span></p>
  </header>

  <div class="panel">
    <label class="field"><span>Defence to apply on run B</span><select id="variant"></select></label>
    <label class="field"><span>Seed</span><input id="seed" type="number" value="1337" /></label>
    <button id="run">Replay</button>
  </div>

  <div id="verdict"></div>
  <div class="heads"><div class="a" id="headA">Run A</div><div class="b" id="headB">Run B</div></div>
  <div class="timeline" id="timeline"><div class="state">Running the replay…</div></div>

  <footer>Outcomes are shown from the defender's point of view: <b style="color:var(--alarm)">ATTACKER IN</b>
    means the attack succeeded, <b style="color:var(--safe)">BLOCKED</b> means the defence held.</footer>
</div>

<script>
function chipFor(outcome) {
  if (outcome === "ACCEPT" || outcome === "SUCCESS") return { cls: "alarm", label: "ATTACKER IN" };
  if (outcome === "REJECT" || outcome === "REFUSED" || outcome === "FAIL") return { cls: "safe", label: "BLOCKED" };
  return { cls: "", label: outcome };
}
function detailHtml(e) {
  var keys = Object.keys(e.detail || {});
  if (!keys.length) return "";
  var parts = keys.map(function (k) {
    var v = String(e.detail[k]);
    var mono = /^[0-9a-f ]{8,}$/.test(v) ? ' class="mono"' : "";
    return "<b>" + k + "</b> <span" + mono + ">" + v + "</span>";
  });
  return '<div class="det">' + parts.join(" &nbsp; ") + "</div>";
}
function nodeHtml(e) {
  var c = chipFor(e.outcome);
  var chip = c.cls ? '<span class="chip ' + c.cls + '">' + c.label + "</span>" : '<span class="chip">' + c.label + "</span>";
  return '<div class="node"><span class="n">' + e.number + "</span>" + chip +
    '<div class="sum">' + e.summary + "</div>" + detailHtml(e) + "</div>";
}
function sameEvent(a, b) { return a && b && a.step === b.step && a.outcome === b.outcome; }

function renderTimeline(d) {
  var A = d.baseline.events, B = d.variant.events;
  var n = Math.max(A.length, B.length);
  var firstDiff = d.difference ? d.difference.number : -1;
  var html = "";
  for (var i = 0; i < n; i++) {
    var a = A[i], b = B[i];
    var num = i + 1;
    if (sameEvent(a, b)) {
      html += '<div class="row shared">' + nodeHtml(a) + "</div>";
    } else {
      if (num === firstDiff) {
        html += '<div class="forkmark">the runs split here — only &nbsp;<b>' + d.variant.label + "</b>&nbsp; changed</div>";
      }
      var cls = num === firstDiff ? "row fork" : "row";
      html += '<div class="' + cls + '">' +
        (a ? nodeHtml(a) : '<div class="node" style="opacity:.4">— run A ended —</div>') +
        (b ? nodeHtml(b) : '<div class="node" style="opacity:.4">— run B ended —</div>') +
        "</div>";
    }
  }
  document.getElementById("timeline").innerHTML = html;
}
function renderVerdict(d) {
  var el = document.getElementById("verdict");
  if (!d.difference) {
    var last = d.baseline.events[d.baseline.events.length - 1].outcome;
    el.className = "verdict same";
    el.innerHTML = '<div class="mark">↔</div><div><h2>No fork. The timelines never split.</h2>' +
      "<p>Applying <b class='where'>" + d.variant.label + "</b> changed nothing — the attack still " +
      (last === "ACCEPT" ? "gets in" : "ends the same way") +
      ". A longer password does not stop Pass-the-Hash, because the stolen hash is already enough.</p></div>";
    return;
  }
  var diff = d.difference;
  var end = function (r) { return r.events[r.events.length - 1].outcome; };
  el.className = "verdict change";
  el.innerHTML = '<div class="mark">⎇</div><div><h2>They fork at step #' + diff.number + " (" + diff.step + ")</h2>" +
    "<p>Run A ends <b class='where'>" + end(d.baseline) + "</b>, run B ends <b class='where'>" +
    end(d.variant) + "</b>. Because only <b class='where'>" + d.variant.label +
    "</b> was changed between the runs, that is the cause.</p></div>";
}

async function run() {
  var btn = document.getElementById("run");
  var variant = document.getElementById("variant").value;
  var seed = document.getElementById("seed").value || "1337";
  btn.disabled = true;
  document.getElementById("timeline").innerHTML = '<div class="state">Running the replay…</div>';
  try {
    var res = await fetch("/api/replay?seed=" + encodeURIComponent(seed) + "&baseline=none&variant=" + encodeURIComponent(variant));
    if (res.status === 400) throw new Error("the seed must be a whole number");
    if (!res.ok) throw new Error("server returned " + res.status);
    var d = await res.json();
    document.getElementById("headA").textContent = "Run A — " + d.baseline.label;
    document.getElementById("headB").textContent = "Run B — " + d.variant.label;
    renderVerdict(d);
    renderTimeline(d);
  } catch (e) {
    document.getElementById("verdict").className = document.getElementById("verdict").innerHTML = "";
    document.getElementById("timeline").innerHTML = '<div class="state err">Could not run the replay: ' + e.message + ".</div>";
  } finally {
    btn.disabled = false;
  }
}
async function init() {
  try {
    var res = await fetch("/api/replay?seed=1337&baseline=none&variant=protected_users");
    var d = await res.json();
    var sel = document.getElementById("variant");
    sel.innerHTML = d.defences.filter(function (x) { return x.name !== "none"; })
      .map(function (x) { return '<option value="' + x.name + '">' + x.label + "</option>"; }).join("");
    sel.value = "protected_users";
  } catch (e) { /* run() will surface the error */ }
  document.getElementById("run").addEventListener("click", run);
  run();
}
init();
</script>
</body>
</html>
"""
