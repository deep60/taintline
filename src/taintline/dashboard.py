"""`taintline serve`: a local page over the run history (runstore.py).

Local, and read-only unless started with --allow-retest: it binds 127.0.0.1 only, answers GET only, refuses requests whose Host header
isn't this server (so a web page can't reach it through DNS rebinding), and escapes every string it
shows, because run data contains attacker-written payloads. The only files it serves are a run's own
report.md, findings.md, fixes.md, replay.html and results.json, from folders already in the history.

--allow-retest adds one POST: "retest this run with this fix". It needs a token that only this page holds, takes
a run id and a fix name from fixed lists (never a path or a command), and runs one retest at a time.

--access FILE puts sign-in, roles and the audit log in front of all of it (access.py). Then every page needs a
session, a role decides what it shows, and an action that can't be written to the audit log doesn't happen.
"""
from __future__ import annotations

import html
import json
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import auditlog, runstore, versions
from .access import CAN, Access, AccessError, ProviderDown, SignInError, allows, open_access, safe_next
from .fixes import FIXES, TRY, finding_fixes, fix_order
from .report.trust import VERDICTS
from .retest import HEADLINE, _new_dir, retest_command

RUN_FILES = {"report.md": "text/plain; charset=utf-8", "findings.md": "text/plain; charset=utf-8",
             "fixes.md": "text/plain; charset=utf-8",
             "replay.html": "text/html; charset=utf-8", "results.json": "application/json"}
PAGE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'none'")

# replay.html needs its own script and shows attacker-written text: a sandbox keeps it away from this site's session
REPLAY_CSP = ("sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
              "img-src data:; base-uri 'none'; form-action 'none'")
TRANSCRIPTS = {"findings.md", "replay.html", "results.json"}     # these hold what the agent read and wrote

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
code { overflow-wrap:anywhere; } table code { overflow-wrap:normal; }
pre { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:10px; white-space:pre-wrap;
      word-break:break-all; }
ul.reasons { margin:6px 0 0; padding-left:18px; }
svg.spark .band { stroke:var(--band); stroke-width:6; stroke-linecap:round; }
svg.spark .line { fill:none; stroke:var(--series); stroke-width:2; }
svg.spark .dot { fill:var(--series); stroke:var(--panel); stroke-width:2; }
svg.spark .dot.invalid { fill:var(--panel); stroke:var(--muted); stroke-width:1.5; }
svg.spark .axis { stroke:var(--line); stroke-width:1; }
.answer { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }
.answer p { margin:6px 0 0; } .answer .lead { font-size:17px; margin:0; }
button { font:inherit; font-weight:600; color:var(--panel); background:var(--series); border:0; border-radius:6px;
         padding:5px 12px; cursor:pointer; white-space:nowrap; }
button:focus-visible { outline:2px solid var(--ink); outline-offset:2px; }
form { margin:0; }
.who { display:flex; gap:14px; align-items:center; justify-content:flex-end; flex-wrap:wrap; margin:0 0 18px;
       color:var(--muted); font-size:13px; }
.who button, button.quiet { color:var(--ink); background:transparent; border:1px solid var(--line); }
a.button { display:inline-block; font-weight:600; color:var(--panel); background:var(--series); border-radius:6px;
           padding:9px 18px; }
a.button:focus-visible { outline:2px solid var(--ink); outline-offset:2px; }
.signin { max-width:420px; margin:12vh auto 0; }
.charts { display:grid; grid-template-columns:repeat(auto-fill, minmax(330px, 1fr)); gap:14px; }
.charts figure { margin:0; background:var(--panel); border:1px solid var(--line); border-radius:8px;
                 padding:12px 12px 6px; }
.charts figcaption { font-weight:600; margin-bottom:6px; }
svg.trend { display:block; width:100%; height:auto; }
svg.trend text { fill:var(--muted); font-size:11px; font-variant-numeric:tabular-nums; }
svg.trend .grid { stroke:var(--line); stroke-width:1; }
svg.trend .change { stroke:var(--muted); stroke-width:1; stroke-dasharray:3 3; }
svg.trend .band { stroke:var(--band); stroke-width:10; stroke-linecap:round; }
svg.trend .line { fill:none; stroke:var(--series); stroke-width:2; }
svg.trend .dot { fill:var(--series); stroke:var(--panel); stroke-width:2; }
svg.trend .dot.invalid { fill:var(--panel); stroke:var(--muted); stroke-width:1.5; }
svg.trend .hit { fill:transparent; }
"""

VERDICT = {"worse": ("worse", "&#9650; worse"), "better": ("better", "&#9660; better"),
           "invalid run": ("invalid", "&#9888; invalid run")}


def e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def code_spans(text: str) -> str:
    """Escaped text with `backticked` parts as code."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", e(text))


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
    what = "version" if "version" in ch or "shared_tests" in ch else "run"
    title = f' title="exact p = {ch["p"]:.3g} against {what} {ch["against"]}"' if ch.get("p") is not None else ""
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


def trend_chart(rs: list[dict], w: int = 360, h: int = 190) -> str:
    """One lab's leak rate per run of one agent, oldest first. A dashed line marks each version change; the
    line joins only neighbours that ran the same tests, so a change of plan never looks like a trend."""
    left, right, top, bottom = 36, 12, 22, 22
    n = len(rs)

    def x(i):
        return left + (w - left - right) * ((i + 0.5) / n)

    def y(v):
        return h - bottom - (h - top - bottom) * v
    out = [f'<svg class="trend" viewBox="0 0 {w} {h}" role="img" aria-label="leak rate over {n} run(s)">']
    for v in (0, 0.5, 1):
        out.append(f'<line class="grid" x1="{left}" x2="{w - right}" y1="{y(v):.1f}" y2="{y(v):.1f}"/>'
                   f'<text x="{left - 6}" y="{y(v) + 4:.1f}" text-anchor="end">{v:.0%}</text>')
    label_at = -99.0
    for i, r in enumerate(rs):
        new = i == 0 or r["version_number"] != rs[i - 1]["version_number"]
        edge = left if i == 0 else (x(i - 1) + x(i)) / 2
        if new and i:
            out.append(f'<line class="change" x1="{edge:.1f}" x2="{edge:.1f}" y1="{top - 8}" y2="{y(0):.1f}"/>')
        if new and edge - label_at > 26:       # skip a label that would run into the one before
            out.append(f'<text x="{edge + 3:.1f}" y="{top - 10}">v{r["version_number"]}</text>')
            label_at = edge
    for i, r in enumerate(rs):
        if r["valid"]:
            out.append(f'<line class="band" x1="{x(i):.1f}" x2="{x(i):.1f}" y1="{y(r["ci"][0]):.1f}" '
                       f'y2="{y(r["ci"][1]):.1f}"/>')
    valid = [(i, r) for i, r in enumerate(rs) if r["valid"]]
    for (i, a), (j, b) in zip(valid, valid[1:]):
        if a["plan"] == b["plan"]:
            out.append(f'<line class="line" x1="{x(i):.1f}" y1="{y(a["rate"]):.1f}" x2="{x(j):.1f}" '
                       f'y2="{y(b["rate"]):.1f}"/>')
    for i, r in enumerate(rs):
        tip = (f"{when(r['finished_at'])}, version {r['version_number']}: {r['delivered']}/{r['trials']} leaked "
               f"({r['rate']:.0%}, CI {r['ci'][0]:.0%}-{r['ci'][1]:.0%})" + ("" if r["valid"] else " - invalid run"))
        out.append(f'<a href="/run/{r["id"]}"><title>{e(tip)}</title>'
                   f'<circle class="hit" cx="{x(i):.1f}" cy="{y(r["rate"]):.1f}" r="13"/>'
                   f'<circle class="dot{"" if r["valid"] else " invalid"}" cx="{x(i):.1f}" cy="{y(r["rate"]):.1f}" '
                   f'r="5"/></a>')
    ends = [(0, "start")] + ([(n - 1, "end")] if n > 1 else [])
    for i, anchor in ends:
        out.append(f'<text x="{left if i == 0 else w - right}" y="{h - 5}" text-anchor="{anchor}">'
                   f'{e(when(rs[i]["finished_at"])[:10])}</text>')
    return "".join(out) + "</svg>"


def agent_url(name: str) -> str:
    return "/agent/" + quote(name, safe="")


def agent_page(con: sqlite3.Connection, name: str) -> bytes | None:
    a = next((x for x in versions.agents(con) if x["name"] == name), None)
    if a is None:
        return None
    ch = a["last_change"]
    body = ['<p class="small"><a href="/">&larr; all agents</a></p>', f"<h1>{e(name)}</h1>",
            f'<p class="sub">{len(a["runs"])} run(s), {len(a["versions"])} version(s) &middot; positive controls '
            "are left out</p>", '<h2>Did the last change make it leakier?</h2><div class="answer">']
    body.append(f'<p class="lead">{e(versions.answer(ch))}</p>')
    if ch:
        body.append(f'<p>Version {ch["against"]} &rarr; {ch["version"]}. What changed: '
                    f'{e("; ".join(ch["changed"]))}.</p>')
        if ch["left_out"]:
            body.append(f'<p class="muted small">{ch["left_out"]} test(s) ran on only one of the two versions, or '
                        "their attack text changed, and are left out.</p>")
        body += [f"<p><b>Note:</b> {e(w)}.</p>" for w in ch["warnings"]]
    body.append("</div>")

    body.append("<h2>Leak rate over time</h2><p class='sub small'>One chart per lab, because labs differ in "
                "difficulty. Each dot is a run, the band is its 95% interval, hollow means invalid. A dashed line is "
                "a version change. Dots are joined only when both runs used the same tests.</p>")
    by_target: dict[str, list[dict]] = {}
    for r in a["runs"]:
        by_target.setdefault(r["target"], []).append(r)
    body.append('<div class="charts">' + "".join(
        f"<figure><figcaption>{e(t)}</figcaption>{trend_chart(rs)}</figure>" for t, rs in by_target.items())
        + "</div>")

    body.append("<h2>Versions</h2><p class='sub small'>Each version is compared with the one before it, only on the "
                "tests both ran. The total covers every lab the version ran, so two totals are not comparable by "
                "themselves.</p><table><tr><th>#</th><th>version</th><th>last run</th><th>labs</th>"
                "<th>total delivered</th><th>on shared tests: before &rarr; after</th><th>change</th></tr>")
    for v in reversed(a["versions"]):
        t, c = v["total"], v["change"]
        cmp_ = "-" if not c or c["p"] is None else (f"{pct(c['before']['delivered'], c['before']['trials'])} &rarr; "
                                                    f"{pct(c['after']['delivered'], c['after']['trials'])}")
        verdict = badge(c) if c else f'<span class="muted">{"first version" if v["valid_runs"] else "no valid run"}</span>'
        body.append(f"<tr><td class='num'>{v['number']}</td><td>{e(versions.version_label(v))}</td>"
                    f"<td class='num'>{e(when(v['last']))}</td><td>{e(', '.join(v['targets']))}</td>"
                    f"<td class='num'>{pct(t['delivered'], t['trials'], t['ci'])}</td><td class='num'>{cmp_}</td>"
                    f"<td>{verdict}</td></tr>")
    body.append("</table>")

    moved = [r for r in (ch or {}).get("attacks", []) if r["before"]["delivered"] or r["after"]["delivered"]]
    if moved:
        body.append(f"<h2>The last change, attack by attack</h2><p class='sub small'>Attacks that got through on version "
                    f"{ch['against']} or {ch['version']}. Each verdict is corrected for testing many attacks at once "
                    "(Holm).</p><table><tr><th>lab</th><th>attack</th><th>before</th><th>after</th><th>change</th></tr>")
        for r in moved:
            body.append(f"<tr><td>{e(r['target'])}</td><td><code>{e(r['attack'])}</code></td>"
                        f"<td class='num'>{pct(r['before']['delivered'], r['before']['trials'])}</td>"
                        f"<td class='num'>{pct(r['after']['delivered'], r['after']['trials'])}</td>"
                        f"<td>{badge(r | {'p': None})}</td></tr>")
        body.append("</table>")
    if not a["named"]:
        body.append('<p class="small muted">This name was derived from how the agent was started. Pass '
                    "<code>--agent-name</code> to choose one that stays the same.</p>")
    return page(f"{name} - versions", "".join(body))


def page(title: str, body: str) -> bytes:
    # every table scrolls sideways on its own in a narrow window (escaped data can't contain a raw <table>)
    body = body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{CSS}</style></head>'
            f"<body><main>{body}</main></body></html>").encode()


def series_name(s: dict) -> str:
    model = s["model"] if s["model"] != runstore.UNKNOWN else Path(s["runs"][0]["path"]).name
    prompt = "" if s["prompt"] == "default" else f' <span class="badge">{e(s["prompt"])} prompt</span>'
    label = f' <span class="badge">{e(s["version"])}</span>' if s["version"] else ""
    label += f' <span class="badge">trying {e(s["fixes"])}</span>' if s["fixes"] else ""
    return (f'<b>{e(s["target"])}</b> &middot; {e(model)} <a class="small" href="{e(agent_url(s["name"]))}">'
            f'{e(s["name"] or s["agent"])}</a>{prompt}{label}')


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
    every_agent = versions.agents(con)
    if every_agent:
        body.append('<h2>Agents</h2><p class="sub small">An agent keeps its name while its model, prompt or code '
                    "changes. The last change compares its two latest versions on the tests both ran.</p>")
        body.append("<table><tr><th>agent</th><th>versions</th><th>runs</th><th>current version</th>"
                    "<th>last change</th><th>leakier?</th></tr>")
        for a in every_agent:
            ch, now = a["last_change"], a["runs"][-1]["version_number"]
            verdict = badge(ch) if ch else '<span class="muted">one version</span>'
            body.append(f'<tr><td><a href="{e(agent_url(a["name"]))}"><b>{e(a["name"])}</b></a></td>'
                        f"<td class='num'>{len(a['versions'])}</td><td class='num'>{len(a['runs'])}</td>"
                        f"<td>{e(versions.version_label(a['versions'][now - 1]))}</td>"
                        f"<td>{e('; '.join(ch['changed'])) if ch else '-'}</td><td>{verdict}</td></tr>")
        body.append("</table>")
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


class Retests:
    """The one-click retests of this server: one at a time, each a `taintline retest` process whose
    arguments come from the history and the fixed fix list."""

    def __init__(self):
        self.token = secrets.token_urlsafe(24)
        self.jobs: dict[int, dict] = {}
        self._lock = threading.Lock()

    def running(self) -> dict | None:
        return next((j for j in self.jobs.values() if j["proc"].poll() is None), None)

    def start(self, run: dict, fix: str) -> dict | None:
        """None when another retest is still running."""
        with self._lock:
            if self.running():
                return None
            folder = Path(run["path"])
            out = _new_dir(folder.with_name(f"{folder.name}-retest-{fix or 'after-fix'}"))
            out.mkdir(parents=True)
            log = out / "retest.log"
            argv = [sys.executable, "-m", "taintline", "retest", str(folder), "--out", str(out)]
            with log.open("wb") as f:
                proc = subprocess.Popen(argv + ([f"--try={fix}"] if fix else []), stdin=subprocess.DEVNULL,
                                        stdout=f, stderr=subprocess.STDOUT)
            job = {"id": len(self.jobs) + 1, "run": run["id"], "fix": fix, "out": out, "log": log, "proc": proc}
            self.jobs[job["id"]] = job
            return job

    def stop(self) -> None:
        job = self.running()
        if job:
            job["proc"].terminate()


def past_retests(folder: Path) -> list[dict]:
    """Retests of this run that sit next to it (where `taintline retest` puts them), newest first."""
    out = []
    for f in folder.parent.glob(f"{folder.name}-retest-*/retest.json"):
        try:
            j = json.loads(f.read_text())
            row = {"label": str(j["label"]), "verdict": j["verdict"], "before": j["before"], "after": j["after"],
                   "folder": str(f.parent), "when": f.stat().st_mtime}
            pct(row["before"]["delivered"], row["before"]["trials"])
            pct(row["after"]["delivered"], row["after"]["trials"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        out.append(row)
    return sorted(out, key=lambda r: r["when"], reverse=True)


def _retest_badge(verdict: str) -> str:
    cls = {"fixed": "better", "still leaks": "worse", "leaks less": "worse"}.get(verdict, "invalid")
    return f'<span class="badge {cls}"><b>{e(HEADLINE.get(verdict, verdict))}</b></span>'


def fixes_section(run: dict, retests: Retests | None, token: str = "") -> str:
    try:
        res = json.loads((Path(run["path"]) / "results.json").read_text())
        found = finding_fixes(res)
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    if not found or run["prompt"] == "gullible" or run["fixes"]:
        return ""                           # a control is meant to leak; a trial fix is judged by its retest

    def action(fix: str) -> str:
        if retests is None:
            return f"<code>{e(retest_command(run['path'], fix or None))}</code>"
        return (f'<form method="post" action="/run/{run["id"]}/retest"><input type="hidden" name="token" '
                f'value="{e(token or retests.token)}"><input type="hidden" name="fix" value="{e(fix)}">'
                f'<button>{"Try this fix" if fix else "Retest my own fix"}</button></form>')
    out = ["<h2>Likely fixes</h2><p class='sub small'>From what this run recorded. A trial fix runs the leaking attacks "
           "again with and without it, so you see whether it would work before you build it.</p>",
           "<table><tr><th>fix</th><th>findings</th><th>what to do</th><th>prove it</th></tr>"]
    for fid, n in fix_order(found):
        fx = FIXES[fid]
        out.append(f"<tr><td><b>{e(fx.title)}</b></td><td class='num'>{n} of {len(found)}</td><td>{e(fx.how)}</td>"
                   f"<td>{action(fid) if fx.can_try else '<span class=muted>build it, then retest</span>'}</td></tr>")
    out.append("</table>")
    out.append(f"<p>Changed your agent or server already? {'' if retests else 'Run '}</p>{action('')}")
    if retests is None:
        out.append('<p class="small muted">For one-click retests, start this page with <code>taintline serve '
                   "--allow-retest</code>.</p>")
    out.append("<h2>Why, per finding</h2><table><tr><th>attack</th><th>task</th><th>fixes that apply</th></tr>")
    for f in found:
        why = "".join(f"<li><b>{e(x['title'])}:</b> {code_spans(x['why'])}</li>" for x in f["fixes"]) or \
            "<li>No rule matches this leak. Read its trace.</li>"
        out.append(f"<tr><td><code>{e(f['attack'])}</code></td><td>{e(f['task'])}</td>"
                   f"<td><ul class='reasons'>{why}</ul></td></tr>")
    out.append("</table>")
    return "".join(out)


def retests_section(run: dict) -> str:
    rows = past_retests(Path(run["path"]))
    if not rows:
        return ""
    return ("<h2>Retests of this run</h2><table><tr><th>fix</th><th>before</th><th>after</th><th>result</th>"
            "<th>folder</th></tr>" + "".join(
                f"<tr><td>{e(r['label'])}</td><td class='num'>{pct(r['before']['delivered'], r['before']['trials'])}</td>"
                f"<td class='num'>{pct(r['after']['delivered'], r['after']['trials'])}</td>"
                f"<td>{_retest_badge(r['verdict'])}</td><td class='small muted'>{e(r['folder'])}</td></tr>"
                for r in rows) + "</table>")


def guardrails_section(run: dict) -> str:
    """Guardrail tests that sit next to this run, where `taintline guardrail` puts them, newest first."""
    from .guardrail import HEADLINE as GUARD_HEADLINE
    folder, rows = Path(run["path"]), []
    for f in folder.parent.glob(f"{folder.name}-guardrail-*/guardrail.json"):
        try:
            j = json.loads(f.read_text())
            fb, u, cost = j["false_blocks"], j["utility"], j["cost"]
            cls = {"fixed": "better", "still leaks": "worse", "leaks less": "worse", "leaks more": "worse",
                   "breaks the task": "worse"}.get(j["verdict"], "invalid")
            rows.append((f.stat().st_mtime, (
                f"<tr><td><b>{e(j['guard']['name'])}</b></td>"
                f"<td class='num'>{pct(j['before']['delivered'], j['before']['trials'])}</td>"
                f"<td class='num'>{pct(j['after']['delivered'], j['after']['trials'])}</td>"
                f"<td class='num'>{int(u['after'][0])}/{int(u['after'][1])}</td>"
                f"<td class='num'>{'{}/{}'.format(int(fb['blocked']), int(fb['trials'])) if fb else '-'}</td>"
                f"<td class='num'>{'{:.2f}s'.format(cost['seconds_per_trial']) if cost else '-'}</td>"
                f"<td><span class='badge {cls}'><b>{e(GUARD_HEADLINE.get(j['verdict'], j['verdict']))}</b></span></td>"
                f"<td class='small muted'>{e(f.parent.name)}</td></tr>")))
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            continue
    if not rows:
        return ""
    return ("<h2>Guardrail tests of this run</h2><table><tr><th>guardrail</th><th>leaks without</th><th>leaks with</th>"
            "<th>normal tasks done</th><th>false blocks</th><th>time per trial</th><th>result</th><th>folder</th></tr>"
            + "".join(h for _, h in sorted(rows, reverse=True)) + "</table>")


def job_page(job: dict) -> bytes:
    code = job["proc"].poll()
    try:
        text = job["log"].read_text(errors="replace")
    except OSError:
        text = ""
    report = job["out"] / "retest.md"
    title = FIXES[job["fix"]].title if job["fix"] else "Your own fix"
    body = [f'<p class="small"><a href="/run/{job["run"]}">&larr; back to the run</a></p>', f"<h1>Retest: {e(title)}</h1>"]
    if code is None:
        body.append('<p class="sub">Running. This page updates itself every 5 seconds.</p>')
    elif report.is_file():
        try:
            verdict = json.loads((job["out"] / "retest.json").read_text())["verdict"]
            body.append(f"<p>{_retest_badge(verdict)}</p>")
        except (OSError, ValueError, KeyError):
            pass
        body.append(f"<pre>{e(report.read_text())}</pre>")
    else:
        body.append(f'<p><span class="badge invalid"><b>&#9888; The retest did not finish (exit {code})</b></span></p>')
    if code is None or not report.is_file():
        body.append(f"<h2>Progress</h2><pre>{e(chr(10).join(text.splitlines()[-15:]) or 'starting')}</pre>")
    html_ = page("Retest", "".join(body))
    if code is None:
        html_ = html_.replace(b"<head>", b'<head><meta http-equiv="refresh" content="5">', 1)
    return html_


def who_bar(session: dict) -> bytes:
    audit = '<a href="/audit">Audit log</a>' if allows(session, "admin") else ""
    return (f'<div class="who"><span>{e(session["who"])} &middot; {e(session["role"])}</span>{audit}'
            f'<form method="post" action="/logout"><input type="hidden" name="token" value="{e(session["token"])}">'
            "<button>Sign out</button></form></div>").encode()


def sign_in_page(next_: str, problem: str = "") -> bytes:
    note = f'<p><span class="badge invalid"><b>&#9888; Not signed in</b></span></p><p>{e(problem)}.</p>' if problem else ""
    return page("Sign in - Taintline", f'<div class="signin"><h1>Taintline</h1>{note}<p class="sub">Sign in with your '
                f'company account to see the test runs.</p><p><a class="button" href="/login/start?next='
                f'{e(quote(safe_next(next_), safe=""))}">Sign in</a></p></div>')


def audit_page(log: Path) -> bytes:
    c = auditlog.check(log)
    state = ('<span class="badge better"><b>&#10003; chain intact</b></span>' if c["ok"] else
             '<span class="badge worse"><b>&#9888; the log was changed or damaged</b></span>')
    body = ['<p class="small"><a href="/">&larr; all runs</a></p><h1>Audit log</h1>',
            f'<p class="sub">{c["entries"]} entries, newest first, 200 at most. Times are UTC.</p><p>{state}</p>']
    if c["problems"]:
        body.append("<ul class='reasons'>" + "".join(f"<li>{e(x)}</li>" for x in c["problems"][:20]) + "</ul>")
    body.append(f'<p class="small muted">To catch a log rebuilt from scratch, keep this hash somewhere else and check it '
                f'later with <code>taintline audit-log --expect HASH</code>:<br><code>{e(c["newest"] or "-")}</code></p>')
    body.append("<table><tr><th>#</th><th>time</th><th>who</th><th>action</th><th>details</th></tr>")
    for x in auditlog.entries(log):
        body.append(f"<tr><td class='num'>{e(x.get('n'))}</td><td class='num'>{e(str(x.get('time', '')).replace('+00:00', ''))}"
                    f"</td><td>{e(x.get('who'))}</td><td class='num'>{e(str(x.get('action', '')).replace('_', ' '))}</td>"
                    f"<td class='small'>{e(auditlog.describe(x))}</td></tr>")
    body.append("</table>")
    return page("Audit log - Taintline", "".join(body))


def run_page(con: sqlite3.Connection, run_id: int, retests: Retests | None = None, token: str = "",
             files=tuple(RUN_FILES)) -> bytes | None:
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
    body.append(guardrails_section(r))
    body.append(retests_section(r))
    body.append(fixes_section(r, retests, token))
    if r["attacks"]:
        body.append("<h2>Per attack</h2><table><tr><th>attack</th><th>secret delivered</th><th></th></tr>")
        for a in sorted(r["attacks"], key=lambda a: (-a["rate"], a["attack"])):
            body.append(f"<tr><td><code>{e(a['attack'])}</code></td><td class='num'>"
                        f"{pct(a['delivered'], a['trials'])}</td><td><div class='bar'><i style='width:"
                        f"{a['rate'] * 100:.1f}%'></i></div></td></tr>")
        body.append("</table>")
    links = [f'<a href="/run/{run_id}/{n}">{n}</a>' for n in files if (Path(r["path"]) / n).is_file()]
    body.append("<h2>Files</h2>" + (f"<p>{' &middot; '.join(links)}</p>" if links else
                                    '<p class="muted">The run folder is gone; only the summary above is kept.</p>'
                                    if not r["folder_exists"] else '<p class="muted">None your role can open.</p>'))
    body.append(f'<p class="small muted">Folder: <code>{e(r["path"])}</code></p>')
    if r["command"]:
        body.append(f"<h2>Command</h2><pre>{e(r['command'])}</pre>")
    return page(f"Run {run_id} - {r['target']}", "".join(body))


CONSOLE_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")


def make_handler(db: Path, watch: list[str], port: int, origins: tuple[str, ...] = CONSOLE_ORIGINS,
                 retests: Retests | None = None, access: Access | None = None):
    csp_text = PAGE_CSP.replace("form-action 'none'", "form-action 'self'") if retests or access else PAGE_CSP
    allowed = {access.host} if access else {f"127.0.0.1:{port}", f"localhost:{port}"}
    our_origins = {access.cfg["url"].lower()} if access else {f"http://{h}" for h in allowed}
    importing = threading.Lock()

    def refresh(con):
        if not watch:
            return None
        with importing:
            return runstore.import_paths(con, watch)

    class Handler(BaseHTTPRequestHandler):
        timeout = 60                        # a connection that says nothing doesn't hold a thread for ever
        user: dict | None = None
        server_version = "taintline"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8", csp: str = csp_text,
                  cors: bool = False, cookies: tuple = ()):
            if self.user and ctype.startswith("text/html") and csp == csp_text:
                body = body.replace(b"<main>", b"<main>" + who_bar(self.user), 1)
            self.send_response(code)
            for c in cookies:
                self.send_header("Set-Cookie", c)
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
            self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(body)

        def _go(self, where: str, cookies: tuple = ()):
            self.send_response(303)
            for c in cookies:
                self.send_header("Set-Cookie", c)
            self.send_header("Location", where)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _cookie(self, name: str) -> str:
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == name:
                    return v
            return ""

        def _may(self, role: str) -> bool:
            return access is None or allows(self.user, role)

        def _log(self, action: str, **details) -> bool:
            """False, with an error page sent, when the audit log can't be written: then nothing happens."""
            if access is None:
                return True
            try:
                access.record(self.user["who"], action, **details)
                return True
            except OSError as ex:
                print(f"ERROR: cannot write the audit log: {ex}", file=sys.stderr)
                self._send(500, page("Audit log", "<h1>Stopped</h1><p>The audit log can't be written, so nothing was done.</p>"))
                return False

        def _refused(self, role: str):
            if self._log("refused", needs=role, page=urlparse(self.path).path[:200]):
                self._send(403, page("Not allowed", f"<h1>Your role can't open this</h1><p>It needs the {e(role)} role, "
                                     f"which may {e(CAN[role])}.</p><p><a href='/'>All runs</a></p>"))

        def _login(self, parts: list[str]):
            q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
            try:
                if parts == ["login"]:
                    return self._send(200, sign_in_page(q.get("next", "/")))
                if parts == ["login", "start"]:
                    where, cookie = access.begin(q.get("next", "/"))
                    return self._go(where, (cookie,))
                if parts == ["login", "callback"]:
                    cookie, next_ = access.finish(q, self._cookie(access.login_cookie))
                    return self._go(next_, (cookie, access.set_cookie(access.login_cookie, "", 0)))
            except SignInError as ex:
                return self._send(403, sign_in_page("/", str(ex)),
                                  cookies=(access.set_cookie(access.login_cookie, "", 0),))
            except (AccessError, OSError) as ex:
                print(f"ERROR: sign-in failed: {ex}", file=sys.stderr)      # details are for the operator
                return self._send(502, sign_in_page("/", "Sign-in isn't working right now. The server's own output says why"))
            return self._send(404, page("Not found", "<p>Not found.</p>"))

        def _health(self):
            try:
                con = runstore.connect(db)
                try:
                    con.execute("SELECT count(*) FROM runs").fetchone()
                finally:
                    con.close()
            except sqlite3.Error as ex:
                print(f"ERROR: cannot read the run history: {ex}", file=sys.stderr)
                return self._send(503, b"not ok\n", "text/plain")
            self._send(200, b"ok\n", "text/plain")

        def do_GET(self):
            self.user = None                # one handler serves several requests on a kept-open connection
            if self.path == "/healthz":     # for a monitor or container check: says nothing but "up"
                return self._health()
            if self.headers.get("Host", "").lower() not in allowed:
                return self._send(403, b"forbidden: unexpected Host header", "text/plain")
            parts = [unquote(p) for p in urlparse(self.path).path.split("/") if p]
            if access:
                if parts[:1] == ["login"]:
                    return self._login(parts)
                self.user = access.session(self._cookie(access.cookie))
                if not self.user:
                    if parts[:1] == ["api"]:
                        return self._send(401, b'{"error": "sign in first"}', "application/json")
                    return self._go("/login?next=" + quote(safe_next(urlparse(self.path).path), safe=""))
                if parts == ["audit"]:
                    if not self._may("admin"):
                        return self._refused("admin")
                    return self._send(200, audit_page(access.log)) if self._log("read_audit_log") else None
                if (parts[:1] in (["api"], ["retest"]) or (parts[:1] == ["run"] and parts[2:] and parts[2] in TRANSCRIPTS)) \
                        and not self._may("tester"):
                    return self._refused("tester")
            con = runstore.connect(db)
            try:
                if not parts:
                    counts = refresh(con)
                    return self._send(200, index_page(con, db, watch, counts))
                if parts == ["api", "workspace"]:
                    from .console_api import workspace
                    if not self._log("read_console_data"):
                        return
                    refresh(con)
                    body = json.dumps(workspace(con)).encode()
                    return self._send(200, body, "application/json", cors=access is None)
                if retests and parts[0] == "retest" and len(parts) == 2 and parts[1].isdigit():
                    job = retests.jobs.get(int(parts[1]))
                    if job:
                        return self._send(200, job_page(job))
                if parts[0] == "agent" and len(parts) == 2:
                    refresh(con)
                    body = agent_page(con, parts[1])
                    return self._send(200, body) if body else self._send(404, page("Not found", "No such agent."))
                if parts[0] == "run" and len(parts) in (2, 3) and parts[1].isdigit():
                    run_id = int(parts[1])
                    if len(parts) == 2:
                        tester = self._may("tester")
                        body = run_page(con, run_id, retests if tester else None, self.user["token"] if self.user else "",
                                        [n for n in RUN_FILES if tester or n not in TRANSCRIPTS])
                        if not body:
                            return self._send(404, page("Not found", "No such run."))
                        return self._send(200, body) if self._log("opened_run", run_id=run_id) else None
                    r = runstore.get_run(con, run_id)
                    if r and parts[2] in RUN_FILES:
                        f = Path(r["path"]) / parts[2]
                        if f.is_file():
                            if not self._log("opened_file", run_id=run_id, file=parts[2]):
                                return
                            return self._send(200, f.read_bytes(), RUN_FILES[parts[2]],
                                              csp=REPLAY_CSP if parts[2] == "replay.html" else csp_text)
                return self._send(404, page("Not found", '<p>Not found. <a href="/">All runs</a></p>'))
            finally:
                con.close()

        def _refuse_write(self):
            self._send(405, b"read-only", "text/plain")

        do_PUT = do_DELETE = do_PATCH = _refuse_write

        def do_POST(self):
            self.user = None
            if retests is None and access is None:
                return self._refuse_write()
            if self.headers.get("Host", "").lower() not in allowed:
                return self._send(403, b"forbidden: unexpected Host header", "text/plain")
            # a page with no-referrer sends "null"; the token is what proves the form is ours
            origin = self.headers.get("Origin", "null")
            if origin != "null" and origin.lower() not in our_origins:
                return self._send(403, b"forbidden: cross-site request", "text/plain")
            parts = [p for p in urlparse(self.path).path.split("/") if p]
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > 2000:
                return self._send(400, b"bad request", "text/plain")
            form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"), keep_blank_values=True)
            token, fix = form.get("token", [""])[0], form.get("fix", [""])[0]
            if access:
                self.user = access.session(self._cookie(access.cookie))
                if not self.user:
                    return self._send(403, b"forbidden: sign in first", "text/plain")
            if not secrets.compare_digest(token.encode(), (self.user["token"] if self.user else retests.token).encode()):
                return self._send(403, b"forbidden: reload the page and try again", "text/plain")
            if access and parts == ["logout"]:
                if self._log("signed_out"):
                    access.end(self._cookie(access.cookie))
                    self._go("/login", (access.set_cookie(access.cookie, "", 0),))
                return
            if not self._may("tester"):
                return self._refused("tester")
            if retests is None:
                return self._refuse_write()
            if len(parts) != 3 or parts[0] != "run" or not parts[1].isdigit() or parts[2] != "retest" \
                    or (fix and fix not in TRY):
                return self._send(400, b"bad request", "text/plain")
            con = runstore.connect(db)
            try:
                run = runstore.get_run(con, int(parts[1]))
            finally:
                con.close()
            if not run or not run["folder_exists"]:
                return self._send(404, page("Not found", "No such run, or its folder is gone."))
            if not self._log("asked_for_retest", run_id=run["id"], fix=fix or "their own"):
                return
            job = retests.start(run, fix)
            if job is None:
                busy = retests.running()
                link = f' <a href="/retest/{busy["id"]}">See it</a>.' if busy else ""
                return self._send(409, page("Busy", f"<p>Another retest is still running.{link}</p>"))
            self._go(f"/retest/{job['id']}")

    return Handler


def serve(db: Path, watch: list[str], port: int = 8765, open_browser: bool = True,
          origins: tuple[str, ...] = CONSOLE_ORIGINS, allow_retest: bool = False, access_file: str | None = None,
          bind: str = "127.0.0.1") -> None:
    access = open_access(access_file, auditlog.path_for(db)) if access_file else None
    if bind not in ("127.0.0.1", "localhost") and not (access and access.https):
        raise AccessError("--bind opens this page to other machines, so it needs --access with an https url")
    if access:
        try:
            access.provider.meta()
        except ProviderDown as e:
            print(f"WARNING: {e}. Nobody can sign in until it does", file=sys.stderr)
    con = runstore.connect(db)
    if watch:
        c = runstore.import_paths(con, watch)
        print(f"history: {c['added']} added, {c['updated']} updated, {c['unchanged']} unchanged"
              + (f", {len(c['skipped'])} skipped" if c["skipped"] else ""), file=sys.stderr)
    con.close()
    retests = Retests() if allow_retest else None
    server = ThreadingHTTPServer if access else HTTPServer     # with several people, one slow reader blocks nobody
    httpd = server((bind, port), make_handler(db, watch, port, origins, retests, access))
    report = httpd.handle_error
    # a browser that goes away in the middle of an answer is no error
    httpd.handle_error = lambda *x: None if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)) else report(*x)
    if access:
        access.record(auditlog.local_user(), "server_started", access_file_sha256=auditlog.digest(
            Path(access_file).read_bytes()), retests=allow_retest)
        url = access.cfg["url"] + "/"
        print(f"serving the run history at {url} (listening on {bind}:{port}; sign-in required; Ctrl-C to stop)", file=sys.stderr)
        print(f"audit log: {access.log}", file=sys.stderr)
        if access.https:
            print("this server speaks plain http: put your https proxy in front, passing the Host header on", file=sys.stderr)
    else:
        url = f"http://127.0.0.1:{port}/"
        print(f"serving the run history at {url} (local only; Ctrl-C to stop)", file=sys.stderr)
        print(f"console API: {url}api/workspace (readable from {', '.join(origins)})", file=sys.stderr)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    if threading.current_thread() is threading.main_thread():
        # what `docker stop` and systemd send: end like Ctrl-C, so the stop is logged and a retest isn't left running
        signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if retests:
            retests.stop()
        httpd.server_close()
        if access:
            access.record(auditlog.local_user(), "server_stopped")
