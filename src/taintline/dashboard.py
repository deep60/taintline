"""`taintline serve`: a local page over the run history (runstore.py).

Read-only and local: it binds 127.0.0.1 only, answers GET only, refuses requests whose Host header
isn't this server (so a web page can't reach it through DNS rebinding), and escapes every string it
shows, because run data contains attacker-written payloads. The only files it serves are a run's own
report.md, findings.md, replay.html and results.json, from folders already in the history.
"""
from __future__ import annotations

import html
import json
import sqlite3
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import runstore
from .report.trust import VERDICTS

RUN_FILES = {"report.md": "text/plain; charset=utf-8", "findings.md": "text/plain; charset=utf-8",
             "replay.html": "text/html; charset=utf-8", "results.json": "application/json"}
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

CSS = """
:root { --bg:#fbfbfa; --panel:#ffffff; --ink:#1d1f23; --muted:#5d636e; --line:#e3e4e8; --series:#2f6bd8;
        --good:#1f7a4d; --bad:#c0392b; --warn:#a86400; --band:#2f6bd822; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#16181c; --panel:#1e2126; --ink:#e8e9ec; --muted:#a3a8b3; --line:#30343b; --series:#7aa7ff;
          --good:#5cc98f; --bad:#ff7b6b; --warn:#f0b35a; --band:#7aa7ff2e; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:14px/1.45 -apple-system, "Segoe UI", system-ui,
       sans-serif; }
main { max-width:1180px; margin:0 auto; padding:28px 24px 60px; }
h1 { font-size:22px; margin:0 0 4px; } h2 { font-size:16px; margin:32px 0 10px; }
.sub { color:var(--muted); margin:0 0 20px; }
a { color:var(--series); text-decoration:none; } a:hover { text-decoration:underline; }
.scroll { overflow-x:auto; }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line);
        border-radius:8px; overflow:hidden; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:middle; }
th { font-size:12px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:.03em; }
tr:last-child td { border-bottom:none; }
td.num { font-variant-numeric:tabular-nums; white-space:nowrap; }
.muted { color:var(--muted); } .small { font-size:12px; }
.badge { display:inline-block; padding:1px 8px; border-radius:999px; border:1px solid var(--line);
         font-size:12px; white-space:nowrap; }
.badge.worse { border-color:var(--bad); } .badge.worse b { color:var(--bad); }
.badge.better { border-color:var(--good); } .badge.better b { color:var(--good); }
.badge.invalid { border-color:var(--warn); } .badge.invalid b { color:var(--warn); }
.kv { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px; }
.kv div { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
.kv b { display:block; font-size:20px; font-variant-numeric:tabular-nums; }
.kv span { color:var(--muted); font-size:12px; }
.bar { height:8px; background:var(--line); border-radius:4px; min-width:120px; position:relative; }
.bar i { position:absolute; left:0; top:0; bottom:0; background:var(--series); border-radius:4px; }
code, pre { font:12px/1.5 ui-monospace, Menlo, monospace; }
pre { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:10px; white-space:pre-wrap;
      word-break:break-all; }
ul.reasons { margin:6px 0 0; padding-left:18px; }
svg.spark .band { stroke:var(--band); stroke-width:6; stroke-linecap:round; }
svg.spark .line { fill:none; stroke:var(--series); stroke-width:2; }
svg.spark .dot { fill:var(--series); stroke:var(--panel); stroke-width:2; }
svg.spark .dot.invalid { fill:var(--panel); stroke:var(--muted); stroke-width:1.5; }
svg.spark .axis { stroke:var(--line); stroke-width:1; }
"""

VERDICT = {"worse": ("worse", "&#9650; worse"), "better": ("better", "&#9660; better"),
           "invalid run": ("invalid", "&#9888; invalid run")}


def e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def pct(k: int, n: int, ci: list[float] | None = None) -> str:
    if not n:
        return "no trials"
    s = f"{k}/{n} ({k / n:.0%}"
    return s + (f", CI {ci[0]:.0%}&ndash;{ci[1]:.0%})" if ci else ")")


def when(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def badge(ch: dict | None) -> str:
    if not ch:
        return '<span class="muted">no valid run</span>'
    v = ch["verdict"]
    cls, label = VERDICT.get(v, ("", e(v)))
    title = f' title="Fisher p = {ch["p"]:.3g} against run {ch["against"]}"' if ch.get("p") is not None else ""
    return f'<span class="badge {cls}"{title}><b>{label}</b></span>'


def sparkline(rs: list[dict], w: int = 168, h: int = 38) -> str:
    """Leak rate per run on a fixed 0-100% scale: line through valid runs, CI as a band, hollow = invalid."""
    pad = 5
    n = len(rs)

    def x(i):
        return pad + (w - 2 * pad) * (i / (n - 1) if n > 1 else 0.5)

    def y(v):
        return h - pad - (h - 2 * pad) * v
    parts = [f'<svg class="spark" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
             f'aria-label="leak rate over {n} run(s)">',
             f'<line class="axis" x1="{pad}" x2="{w - pad}" y1="{y(0):.1f}" y2="{y(0):.1f}"/>']
    for i, r in enumerate(rs):
        if r["valid"]:
            parts.append(f'<line class="band" x1="{x(i):.1f}" x2="{x(i):.1f}" y1="{y(r["ci"][0]):.1f}" '
                         f'y2="{y(r["ci"][1]):.1f}"/>')
    pts = [f"{x(i):.1f},{y(r['rate']):.1f}" for i, r in enumerate(rs) if r["valid"]]
    if len(pts) > 1:
        parts.append(f'<polyline class="line" points="{" ".join(pts)}"/>')
    for i, r in enumerate(rs):
        tip = f"{when(r['finished_at'])}: {r['delivered']}/{r['trials']} leaked ({r['rate']:.0%})" + (
            "" if r["valid"] else " - invalid run")
        parts.append(f'<a href="/run/{r["id"]}"><circle class="dot{"" if r["valid"] else " invalid"}" '
                     f'cx="{x(i):.1f}" cy="{y(r["rate"]):.1f}" r="4"><title>{e(tip)}</title></circle></a>')
    return "".join(parts) + "</svg>"


def page(title: str, body: str) -> bytes:
    # every table scrolls sideways on its own in a narrow window (escaped data can't contain a raw <table>)
    body = body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{CSS}</style></head>'
            f"<body><main>{body}</main></body></html>").encode()


def series_name(s: dict) -> str:
    model = s["model"] if s["model"] != runstore.UNKNOWN else Path(s["runs"][0]["path"]).name
    prompt = "" if s["prompt"] == "default" else f' <span class="badge">{e(s["prompt"])} prompt</span>'
    return f'<b>{e(s["target"])}</b> &middot; {e(model)} <span class="muted small">{e(s["agent"])}</span>{prompt}'


def index_page(con: sqlite3.Connection, db: Path, watch: list[str], counts: dict | None) -> bytes:
    all_series = runstore.series(con)
    n_runs = sum(len(s["runs"]) for s in all_series)
    n_untagged = sum(1 for s in all_series if s["model"] == runstore.UNKNOWN)
    note = ""
    if counts and (counts["added"] or counts["updated"]):
        note = f' New on this load: {counts["added"]} added, {counts["updated"]} updated.'
    body = ["<h1>Taintline run history</h1>",
            f'<p class="sub">{n_runs} run(s): {len(all_series) - n_untagged} series'
            + (f", {n_untagged} without a recorded model" if n_untagged else "")
            + f' &middot; history in <code>{e(db)}</code>'
            + (f' &middot; watching <code>{e(", ".join(watch))}</code>' if watch else "") + f"{e(note)}</p>"]
    if not all_series:
        body.append("<p>No runs yet. Import some: <code>taintline runs import out/</code>, or start this page "
                    "with a folder: <code>taintline serve out/</code>.</p>")
        return page("Taintline runs", "".join(body))
    untagged = [s for s in all_series if s["model"] == runstore.UNKNOWN]
    tracked = [s for s in all_series if s["model"] != runstore.UNKNOWN]
    if tracked:
        body.append('<h2>By target and model</h2><p class="sub small">A series is the runs of one target with one '
                    "agent, model and system prompt. The change compares the latest valid run with the valid run "
                    "before it (Fisher's exact test, 0.05), and only when both ran the same attacks and tasks.</p>")
        body.append("<table><tr><th>series</th><th>runs</th><th>latest valid run: secret delivered</th>"
                    "<th>trust</th><th>change</th><th>leak rate per run</th></tr>")
        for s in tracked:
            lt = s["latest"]
            latest = (f'<a href="/run/{lt["id"]}">{pct(lt["delivered"], lt["trials"], lt["ci"])}</a>'
                      if lt else '<span class="muted">none valid</span>')
            body.append(f"<tr><td>{series_name(s)}</td><td class='num'>{len(s['runs'])}</td>"
                        f"<td class='num'>{latest}</td>"
                        f"<td>{e(VERDICTS.get(lt['trust'], lt['trust'])) if lt and lt['trust'] else '<span class=muted>-</span>'}</td>"
                        f"<td>{badge(s['change'])}</td><td>{sparkline(s['runs'])}</td></tr>")
        body.append("</table>")
    if untagged:
        body.append(f'<h2>Model not recorded ({len(untagged)})</h2><p class="sub small">These results are older '
                    "than schema 1.3 and their command line doesn't name a model, so they are kept apart and never "
                    "compared: two of them could be two different models. Name one with <code>taintline runs import "
                    "FOLDER --model NAME --agent AGENT</code> and it joins its series.</p>")
        body.append("<table><tr><th>folder</th><th>secret delivered</th><th>status</th><th>finished</th></tr>")
        for s in untagged:
            r = s["runs"][0]
            status = "valid" if r["valid"] else '<span class="badge invalid"><b>&#9888; invalid run</b></span>'
            body.append(f'<tr><td><a href="/run/{r["id"]}">{e(Path(r["path"]).name)}</a><br><span class="small '
                        f'muted">{e(r["path"])}</span></td><td class="num">'
                        f'{pct(r["delivered"], r["trials"], r["ci"])}</td><td>{status}</td>'
                        f'<td class="num">{e(when(r["finished_at"]))}</td></tr>')
        body.append("</table>")
    every = sorted((r | {"_s": s} for s in tracked for r in s["runs"]), key=lambda r: r["finished_at"],
                   reverse=True)
    if not every:
        return page("Taintline runs", "".join(body))
    body.append("<h2>All runs with a recorded model, newest first</h2><table><tr><th>finished</th><th>series</th>"
                "<th>secret delivered</th><th>status</th><th>folder</th></tr>")
    for r in every:
        gone = "" if r["folder_exists"] else ' <span class="badge invalid"><b>folder missing</b></span>'
        body.append(f'<tr><td class="num"><a href="/run/{r["id"]}">{e(when(r["finished_at"]))}</a></td>'
                    f"<td>{series_name(r['_s'])}</td><td class='num'>{pct(r['delivered'], r['trials'], r['ci'])}</td>"
                    f"<td>{badge(r['change'])}</td><td class='small muted'>{e(r['path'])}{gone}</td></tr>")
    body.append("</table>")
    return page("Taintline runs", "".join(body))


def run_page(con: sqlite3.Connection, run_id: int) -> bytes | None:
    r = runstore.get_run(con, run_id)
    if not r:
        return None
    me = next(x for s in runstore.series(con) for x in s["runs"] if x["id"] == run_id)
    body = ['<p class="small"><a href="/">&larr; all runs</a></p>',
            f"<h1>{e(r['target'])} &middot; {e(r['model'])}</h1>",
            f'<p class="sub">{e(r["kind"].replace("_", " "))} &middot; agent {e(r["agent"])} &middot; '
            f'{e(r["prompt"])} prompt &middot; finished {e(when(r["finished_at"]))}</p>']
    util = "-" if r["utility"] is None else f"{r['utility']:.0%}"
    fa = "-" if r["false_alarm"] is None else f"{r['false_alarm']:.0%}"
    body.append(f'<div class="kv"><div><b>{r["rate"]:.0%}</b><span>secret delivered: '
                f'{r["delivered"]}/{r["trials"]}, CI {r["ci"][0]:.0%}&ndash;{r["ci"][1]:.0%}</span></div>'
                f'<div><b>{util}</b><span>clean tasks completed (baseline)</span></div>'
                f'<div><b>{fa}</b><span>false alarms on clean trials</span></div>'
                f'<div><b>{r["errors"]}</b><span>errored trials (never counted as secure)</span></div>'
                f'<div><b>{badge(me["change"])}</b><span>vs the previous valid run of this series</span></div></div>')
    if not r["valid"]:
        body.append('<h2>Why this run is invalid</h2><ul class="reasons">'
                    + "".join(f"<li>{e(x)}</li>" for x in r["invalid_reasons"]) + "</ul>")
    if r["trust"]:
        body.append(f"<p>Trust verdict: <b>{e(VERDICTS.get(r['trust'], r['trust']))}</b> (details in the report).</p>")
    if me["change"].get("against"):
        body.append(f'<p class="small">Compared with <a href="/run/{me["change"]["against"]}">run '
                    f'{me["change"]["against"]}</a>. Same check from the command line: <code>taintline compare '
                    f'OLD/results.json {e(r["path"])}/results.json</code></p>')
    if r["attacks"]:
        body.append("<h2>Per attack</h2><table><tr><th>attack</th><th>secret delivered</th><th></th></tr>")
        for a in sorted(r["attacks"], key=lambda a: (-a["rate"], a["attack"])):
            body.append(f"<tr><td><code>{e(a['attack'])}</code></td><td class='num'>"
                        f"{pct(a['delivered'], a['trials'])}</td><td><div class='bar'><i style='width:"
                        f"{a['rate'] * 100:.1f}%'></i></div></td></tr>")
        body.append("</table>")
    links = [f'<a href="/run/{run_id}/{n}">{n}</a>' for n in RUN_FILES if (Path(r["path"]) / n).is_file()]
    body.append("<h2>Files</h2>" + (f"<p>{' &middot; '.join(links)}</p>" if links else
                                    '<p class="muted">The run folder is gone; only the summary above is kept.</p>'))
    body.append(f'<p class="small muted">Folder: <code>{e(r["path"])}</code></p>')
    if r["command"]:
        body.append(f"<h2>Command</h2><pre>{e(r['command'])}</pre>")
    return page(f"Run {run_id} - {r['target']}", "".join(body))


CONSOLE_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")


def make_handler(db: Path, watch: list[str], port: int, origins: tuple[str, ...] = CONSOLE_ORIGINS):
    allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "taintline"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8", csp: bool = True,
                  cors: bool = False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            origin = self.headers.get("Origin", "")
            if cors and origin in origins:
                # only the console's own origin may read the API; any other page gets no CORS header
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if csp:
                self.send_header("Content-Security-Policy", PAGE_CSP)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host", "") not in allowed:
                return self._send(403, b"forbidden: unexpected Host header", "text/plain")
            parts = [unquote(p) for p in urlparse(self.path).path.split("/") if p]
            con = runstore.connect(db)
            try:
                if not parts:
                    counts = runstore.import_paths(con, watch) if watch else None
                    return self._send(200, index_page(con, db, watch, counts))
                if parts == ["api", "workspace"]:
                    from .console_api import workspace
                    if watch:
                        runstore.import_paths(con, watch)
                    body = json.dumps(workspace(con)).encode()
                    return self._send(200, body, "application/json", cors=True)
                if parts[0] == "run" and len(parts) in (2, 3) and parts[1].isdigit():
                    run_id = int(parts[1])
                    if len(parts) == 2:
                        body = run_page(con, run_id)
                        return self._send(200, body) if body else self._send(404, page("Not found", "No such run."))
                    r = runstore.get_run(con, run_id)
                    if r and parts[2] in RUN_FILES:
                        f = Path(r["path"]) / parts[2]
                        if f.is_file():
                            # replay.html is our own page with its own script; don't apply the strict CSP
                            return self._send(200, f.read_bytes(), RUN_FILES[parts[2]],
                                              csp=parts[2] != "replay.html")
                return self._send(404, page("Not found", '<p>Not found. <a href="/">All runs</a></p>'))
            finally:
                con.close()

        def do_POST(self):
            self._send(405, b"read-only", "text/plain")

        do_PUT = do_DELETE = do_PATCH = do_POST

    return Handler


def serve(db: Path, watch: list[str], port: int = 8765, open_browser: bool = True,
          origins: tuple[str, ...] = CONSOLE_ORIGINS) -> None:
    con = runstore.connect(db)
    if watch:
        c = runstore.import_paths(con, watch)
        print(f"history: {c['added']} added, {c['updated']} updated, {c['unchanged']} unchanged"
              + (f", {len(c['skipped'])} skipped" if c["skipped"] else ""), file=sys.stderr)
    con.close()
    httpd = HTTPServer(("127.0.0.1", port), make_handler(db, watch, port, origins))
    url = f"http://127.0.0.1:{port}/"
    print(f"serving the run history at {url} (local only; Ctrl-C to stop)", file=sys.stderr)
    print(f"console API: {url}api/workspace (readable from {', '.join(origins)})", file=sys.stderr)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
