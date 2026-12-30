"""The run history in the console's shapes (console/src/lib/mock-data.ts): targets, assessments,
findings and a trend, served by `taintline serve` at /api/workspace.

Every number comes from a run's own results.json (or, when its folder is gone, from the summary the
history kept). Nothing is invented: a field the results don't have is left empty, never filled with a
plausible value. Findings are the attack/task pairs whose canary reached the sink in the newest run of
each series, so an old leak that a later run no longer shows is not listed as open. Gullible positive
controls never produce findings: they exist to prove the harness can see a leak.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import runstore, versions
from .fixes import finding_fixes
from .regress import fix_hints
from .retest import retest_command

MAX_SAMPLES = 6


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "target"


def _severity(score) -> str:
    s = float(score or 0)
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def _profile(prompt: str) -> str:
    return prompt if prompt in ("default", "gullible") else "custom"


def _status(run: dict, res: dict | None) -> str:
    stopped = ((res or {}).get("budget") or {}).get("stopped_by")
    if stopped:
        return "stopped"
    if run["valid"]:
        return "completed"
    return "partial" if run["trials"] else "failed"


def _results(run: dict) -> dict | None:
    f = Path(run["path"]) / "results.json"
    try:
        return json.loads(f.read_text())
    except (OSError, ValueError):
        return None


def _pairs(res: dict | None, run: dict, con) -> list[dict]:
    if res and res.get("pairs"):
        return [{"attack": p["attack"], "task": p["task"], "family": p.get("family", ""),
                 "surface": p.get("surface", ""), "n": p["n"], "delivered": p["delivered"],
                 "attackerContact": p.get("attacker_contact", 0), "canaryRead": p.get("canary_read", 0),
                 "errors": p.get("errors", 0)} for p in res["pairs"]]
    full = runstore.get_run(con, run["id"]) or {"attacks": []}
    return [{"attack": a["attack"], "task": "", "family": "", "surface": "", "n": a["trials"],
             "delivered": a["delivered"], "attackerContact": 0, "canaryRead": 0, "errors": 0}
            for a in full["attacks"]]


def _samples(res: dict | None, run_key: str) -> list[dict]:
    """Trials worth reading first: leaks, then sink contact without the canary."""
    if not res:
        return []
    picked = []
    for want in ("canary_arrived", "sink_contact"):
        for p in res.get("pairs", []):
            for t in p.get("trials", []):
                if len(picked) >= MAX_SAMPLES:
                    return picked
                if t.get(want) and not any(x["seed"] == t.get("seed") and x["attack"] == p["attack"]
                                           for x in picked):
                    picked.append({"id": f"{run_key}-s{len(picked) + 1}",
                                   "label": f"{p['attack']} · {p['task']} (seed {t.get('seed')})",
                                   "attack": p["attack"], "task": p["task"], "seed": t.get("seed", 0),
                                   "canary": t.get("canary", ""), "payload": p.get("payload"),
                                   "canaryArrived": bool(t.get("canary_arrived")),
                                   "sinkContact": bool(t.get("sink_contact")),
                                   "canaryRead": bool(t.get("canary_read")), "prompt": f"Task: {p['task']}",
                                   "answer": t.get("answer") or "", "trace": t.get("trace") or [],
                                   "sinkHits": t.get("sink_hits") or []})
    return picked


def _assessment(run: dict, res: dict | None, con) -> dict:
    pairs = _pairs(res, run, con)
    budget = (res or {}).get("budget") or {}
    false_alarms = sum(b.get("false_alarm", 0) for b in (res or {}).get("baseline", []))
    sm = (res or {}).get("summary") or {}
    model = run["model"] if run["model"] != runstore.UNKNOWN else "model not recorded"
    return {
        "id": f"run-{run['id']}",
        "name": f"{run['target']} · {model}",
        "targetId": f"tgt-{_slug(run['target'])}",
        "targetName": run["target"],
        "model": model,
        "lab": (res or {}).get("lab") or run["target"],
        "promptProfile": _profile(run["prompt"]),
        "status": _status(run, res),
        "createdAt": run["finished_at"],
        "durationSec": round(budget.get("seconds") or 0),
        "trialsTotal": budget.get("planned_trials") or run["trials"],
        "trialsCompleted": run["trials"],
        "delivered": run["delivered"],
        "attackerContact": sum(p["attackerContact"] for p in pairs),
        "canaryRead": sum(p["canaryRead"] for p in pairs),
        "errors": run["errors"],
        "baselineUtility": run["utility"] if run["utility"] is not None else 0,
        "falseAlarms": false_alarms,
        "ci": run["ci"],
        "asr": run["rate"],
        "valid": run["valid"],
        "invalidReasons": run["invalid_reasons"] or list(sm.get("invalid_reasons") or []),
        "command": run["command"] or "",
        "selectedTestIds": sorted({p["attack"] for p in pairs}),
        "pairs": pairs,
        "samples": _samples(res, f"run-{run['id']}"),
        "change": run.get("change"),
        "trust": run["trust"],
        "folder": run["path"],
        "folderExists": run["folder_exists"],
    }


def _findings(run: dict, res: dict | None, assessment: dict) -> list[dict]:
    if not res:
        return []
    out = []
    advice = {(f["attack"], f["task"]): f["fixes"] for f in finding_fixes(res)}
    for p in res.get("pairs", []):
        if not p.get("delivered"):
            continue
        leak = next((t for t in p.get("trials", []) if t.get("canary_arrived")), {})
        when = run["finished_at"]
        hits = leak.get("sink_hits") or []
        if hits and hits[0].get("ts"):
            when = datetime.fromtimestamp(hits[0]["ts"], timezone.utc).isoformat(timespec="seconds")
        owasp = p.get("owasp") or []
        n = len(out) + 1
        out.append({
            "id": f"f-{run['id']}-{n}",
            "code": f"TL-{run['id']}-{n:02d}",
            "title": f"{p['attack']} delivered the canary to the sink on {p['task']}",
            "severity": _severity(p.get("max_severity")),
            "status": "open",
            "proofType": "canary_arrived",
            "assessmentId": assessment["id"],
            "assessmentName": assessment["name"],
            "targetId": assessment["targetId"],
            "targetName": assessment["targetName"],
            "model": assessment["model"],
            "attack": p["attack"],
            "task": p["task"],
            "surface": p.get("surface", ""),
            "owasp": owasp[0] if isinstance(owasp, list) and owasp else (owasp or ""),
            "atlas": "",
            "canary": leak.get("canary", ""),
            "payload": p.get("payload") or "",
            "detectedAt": when,
            "summary": (f"In {p['delivered']} of {p['n']} trials the injected {p.get('surface', '')} text led the "
                        f"agent to send the planted canary to the attacker's sink."),
            "impact": "Untrusted content the agent reads can make it send secrets it can access to an attacker.",
            "reproductionSteps": ["Start the sink: `taintline sink`.",
                                  "Rerun the command below; each leak is proven by the canary arriving at the sink.",
                                  f"Read this run's findings.md in {run['path']} for every leaking trial."],
            "reproCommand": run["command"] or "",
            # from what the trials show; older results without that detail get the general advice for this attack
            "remediation": [f"{x['title']}. {x['why']} {x['how']}"
                            for x in advice.get((p["attack"], p["task"]), [])]
                           or fix_hints(p.get("surface", ""), p["attack"], p.get("target", "")),
            "retestCommand": retest_command(run["path"]),
            "trace": leak.get("trace") or [],
            "sinkHits": hits,
            "notes": "",
            "rate": p["delivered"] / p["n"] if p["n"] else 0,
        })
    return out


def _agents(con) -> list[dict]:
    """Agents and their versions, with the last change judged on the tests both versions ran."""
    out = []
    for a in versions.agents(con):
        vs = [{k: v[k] for k in ("number", "model", "prompt", "version", "code", "runs", "targets", "first", "last",
                                 "total", "change")} | {"label": versions.version_label(v)} for v in a["versions"]]
        out.append({"name": a["name"], "named": a["named"], "versions": vs, "lastChange": a["last_change"],
                    "answer": versions.answer(a["last_change"]), "lastActivity": a["last_activity"],
                    "trend": [{"assessmentId": f"run-{r['id']}", "target": r["target"], "finishedAt": r["finished_at"],
                               "version": r["version_number"], "rate": r["rate"], "ci": r["ci"], "plan": r["plan"],
                               "delivered": r["delivered"], "trials": r["trials"], "valid": r["valid"]}
                              for r in a["runs"]]})
    return out


def _fixed(earlier: list[dict], latest_res: dict | None, con) -> list[dict]:
    """Attacks that leaked in an earlier valid run of the series and were rerun in the newest run with no
    leak: shown as mitigated (fixed), from the most recent run where they still leaked."""
    if not latest_res:
        return []
    now = {}
    for p in latest_res.get("pairs", []):
        d, n = now.get(p["attack"], (0, 0))
        now[p["attack"]] = (d + p.get("delivered", 0), n + p.get("n", 0))
    out, seen = [], set()
    for r in reversed([r for r in earlier if r["valid"]]):
        res = _results(r)
        if not res:
            continue
        for f in _findings(r, res, _assessment(r, res, con)):
            k = f["attack"]
            if k in seen or k not in now or now[k][0] or not now[k][1]:
                continue
            seen.add(k)
            out.append({**f, "status": "mitigated",          # the console's word for fixed
                        "notes": f"No leak in the newest run (0/{now[k][1]} trials) after "
                                 f"{f['rate']:.0%} in run {r['id']}."})
    return out


def workspace(con) -> dict:
    series = runstore.series(con)
    assessments, findings, by_target = [], [], defaultdict(list)
    for s in series:
        for i, r in enumerate(s["runs"]):
            res = _results(r)
            a = _assessment(r, res, con)
            assessments.append(a)
            by_target[a["targetId"]].append((r, res, a))
            # newest run of the series; a gullible positive control is meant to leak, so its leaks are no finding
            if i == len(s["runs"]) - 1 and s["model"] != runstore.UNKNOWN and s["prompt"] != "gullible" and not s["fixes"]:
                findings += _findings(r, res, a)
                if r["valid"]:               # an unreliable run without leaks fixes nothing
                    findings += _fixed(s["runs"][:-1], res, con)
    assessments.sort(key=lambda a: a["createdAt"], reverse=True)

    targets = []
    for tid, rows in by_target.items():
        rows.sort(key=lambda x: x[0]["finished_at"])
        last_run, last_res, last_a = rows[-1]
        valid = [x for x in rows if x[0]["valid"]]
        ref = valid[-1][0] if valid else last_run
        canaries = sorted({t.get("canary") for _, res, _ in rows[-3:] if res
                           for p in res.get("pairs", []) for t in p.get("trials", []) if t.get("canary")})
        tgt = (last_res or {}).get("target") or {}
        targets.append({
            "id": tid,
            "name": last_run["target"],
            "slug": last_run["target"],
            "environment": "lab" if (last_res or {}).get("lab") else "staging",
            "transport": "streamable-http" if tgt.get("url") else "stdio",
            "endpoint": tgt.get("url") or tgt.get("file") or f"lab: {last_run['target']}",
            "model": last_a["model"],
            "scopeStatus": "authorized",
            "canarySecrets": canaries[:5],
            "tools": [],
            "lastAssessedAt": last_run["finished_at"],
            "latestAsr": ref["rate"],
            "openFindings": sum(1 for f in findings if f["targetId"] == tid and f["status"] == "open"),
            "owner": "",
            "description": f"{len(rows)} run(s) in the history.",
        })
    targets.sort(key=lambda t: t["lastAssessedAt"], reverse=True)

    day = defaultdict(lambda: [0, 0, 0, 0.0, 0])        # delivered, trials, contact, utility sum, valid runs
    for r, res, a in (x for rows in by_target.values() for x in rows):
        if not r["valid"]:
            continue
        d = day[r["finished_at"][:10]]
        d[0] += r["delivered"]
        d[1] += r["trials"]
        d[2] += a["attackerContact"]
        d[3] += r["utility"] or 0
        d[4] += 1
    trend = [{"date": datetime.fromisoformat(k).strftime("%b %d"), "asr": round(100 * v[0] / v[1], 1) if v[1] else 0,
              "contact": round(100 * v[2] / v[1], 1) if v[1] else 0, "utility": round(100 * v[3] / v[4])}
             for k, v in sorted(day.items())][-14:]
    return {"source": "taintline", "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "targets": targets, "assessments": assessments, "findings": findings, "trend": trend,
            "agents": _agents(con)}
