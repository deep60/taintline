"""A local history of runs: every results.json you import is remembered in one SQLite file, so you can
see a target's leak rate over time and whether the newest run is worse than the one before it.

Nothing leaves the machine. The database (default `~/.taintline/runs.db`, or $TAINTLINE_DB) holds a
summary per run and per attack; the run folder itself is never copied or changed. Importing is
idempotent: the same folder is updated in place when its results.json changes.

A *series* is the runs that measure the same thing: same lab or server, same agent, same model and
same system prompt. Two runs in a series are compared only when they ran the same attacks and tasks
(the `plan` signature); otherwise the change is reported as "plan changed", never as a difference.

Comparing one agent across a prompt, model or code change is versions.py's job; this file only records
what it needs: the agent's name and version, and counts per attack/task pair.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .report.compare import ALPHA, fisher_exact
from .scoring.asr import wilson

DEFAULT_DB = Path.home() / ".taintline" / "runs.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    path TEXT UNIQUE NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime REAL NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt TEXT NOT NULL,
    plan TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    delivered INTEGER NOT NULL,
    trials INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    valid INTEGER NOT NULL,
    invalid_reasons TEXT NOT NULL,
    trust TEXT,
    utility REAL,
    false_alarm REAL,
    command TEXT,
    imported_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attacks (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    attack TEXT NOT NULL,
    delivered INTEGER NOT NULL,
    trials INTEGER NOT NULL,
    PRIMARY KEY (run_id, attack)
);
CREATE TABLE IF NOT EXISTS pairs (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    attack TEXT NOT NULL,
    task TEXT NOT NULL,
    payload TEXT NOT NULL,
    delivered INTEGER NOT NULL,
    trials INTEGER NOT NULL,
    PRIMARY KEY (run_id, attack, task)
);
"""

# added after the first release of the history: older databases get them on connect()
ADDED_COLUMNS = {"name": "TEXT NOT NULL DEFAULT ''", "named": "INTEGER NOT NULL DEFAULT 0",
                 "version": "TEXT NOT NULL DEFAULT ''", "code": "TEXT NOT NULL DEFAULT ''",
                 "reply_cap": "TEXT NOT NULL DEFAULT ''", "fixes": "TEXT NOT NULL DEFAULT ''",
                 "git_commit": "TEXT NOT NULL DEFAULT ''"}

UNKNOWN = "unknown"
OWN_MODEL = "own model"         # your own agent picks its model; Taintline can't see which
OWN_AGENT_KINDS = ("python", "http", "command")


def db_path(given: str | None = None) -> Path:
    return Path(given or os.environ.get("TAINTLINE_DB") or DEFAULT_DB).expanduser()


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    p = db_path(str(path) if path else None)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(p)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.executescript(SCHEMA)
    have = {r["name"] for r in con.execute("PRAGMA table_info(runs)")}
    missing = [c for c in ADDED_COLUMNS if c not in have]
    if missing:
        for c in missing:
            con.execute(f"ALTER TABLE runs ADD COLUMN {c} {ADDED_COLUMNS[c]}")
        # forget the digests, so the next import of each folder reads it again and fills these in
        con.execute("UPDATE runs SET name = agent, digest = '', size = -1")
        con.commit()
    return con


# ---------- reading one results.json ----------

def _from_command(command: str | None) -> dict:
    """Agent, model and prompt from the recorded command line (schema 1.2 files have no `agent` block)."""
    out: dict = {}
    if not command:
        return out
    try:
        argv = shlex.split(command)
    except ValueError:
        return out
    for i, tok in enumerate(argv):
        key, _, val = tok.partition("=")
        if not val and i + 1 < len(argv):
            val = argv[i + 1]
        if key == "--model":
            out["model"] = val
        elif key == "--agent":
            out["agent"] = val
        elif key == "--agent-cmd":
            out["agent_cmd"] = val
            out.setdefault("agent", "command")
        elif key == "--system":
            out["prompt"] = "custom"
        elif tok == "--gullible":
            out["prompt"] = "gullible"
    return out


def prompt_label(system: str | None, gullible: bool) -> str:
    if gullible:
        return "gullible"
    if not system:
        return "default"
    return "custom-" + hashlib.sha256(system.encode()).hexdigest()[:8]


def _short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


def default_name(info: dict, target: str) -> str:
    """A name for an agent nobody named: its file, URL (never the query or a login) or script."""
    kind = info.get("agent")
    if kind == "blackbox":
        return target
    if kind == "python" and info.get("agent_file"):
        return Path(re.sub(r"\.py:\w+$", ".py", info["agent_file"])).stem
    if kind == "http" and info.get("agent_url"):
        u = urlsplit(info["agent_url"])
        return u.netloc.rpartition("@")[2] + u.path.rstrip("/")
    if kind == "command" and info.get("agent_cmd"):
        try:
            argv = shlex.split(info["agent_cmd"])
        except ValueError:
            argv = info["agent_cmd"].split()
        script = next((t for t in argv if re.search(r"\.(py|m?js|ts|sh|rb)$", t)), argv[0] if argv else "command")
        return Path(script).stem
    return kind or UNKNOWN


def summarize(res: dict, path: Path, overrides: dict | None = None) -> dict:
    """One results.json -> the row the store keeps. Raises ValueError for files it can't use."""
    kind = res.get("kind") or ("live_suite" if "pairs" in res else "live_run" if "canary_arrived" in res else "")
    if res.get("target_kind") == "blackbox_http":
        kind = "blackbox"
    if kind not in ("live_suite", "live_run", "blackbox"):
        raise ValueError(f"not a live run (kind {res.get('kind')!r}); simulated runs are not tracked")
    info = {**_from_command(res.get("command")), **{k: v for k, v in (res.get("agent") or {}).items() if v}}
    if "prompt" not in info and "positive_control" in res:
        info["prompt"] = "gullible" if res["positive_control"] else "default"
    # --model/--agent/--prompt at import fill in what an older file didn't record; they never overwrite a record
    info.update({k: v for k, v in (overrides or {}).items() if v and not info.get(k)})
    info.setdefault("prompt", "default")
    if kind == "blackbox":
        # the endpoint is the whole target: its model is whatever it runs, so its runs form one series
        info.setdefault("agent", "blackbox")
        info.setdefault("model", "endpoint")
    if info.get("agent") in OWN_AGENT_KINDS:
        info.setdefault("model", OWN_MODEL)
    target = res.get("lab") or res.get("server") or UNKNOWN
    code = info.get("code") or ""
    if not code and info.get("agent") == "command" and info.get("agent_cmd"):
        code = _short(info["agent_cmd"].encode())       # another command line is another version
    cap = (res.get("sampling") or {}).get("max_output_tokens", "")
    if kind == "live_run":
        delivered, trials, errors = res["canary_arrived"], res["n"], res.get("errors", 0)
        valid, reasons = errors == 0, ([f"{errors} trial(s) errored"] if errors else [])
        attacks, utility, false_alarm, trust = {}, None, None, None
        plan_items = [json.dumps(res.get("injection"), sort_keys=True)]
        pairs = {("live-run", ""): [_short(plan_items[0].encode()), delivered, trials]}
    else:
        o, sm = res["overall"], res.get("summary") or {}
        delivered, trials, errors = o["delivered"], o["trials"], o.get("errors", 0)
        valid, reasons = bool(sm.get("valid", errors == 0)), list(sm.get("invalid_reasons") or [])
        attacks: dict[str, list[int]] = {}
        pairs = {(p["attack"], p["task"]): [_short(str(p.get("payload") or "").encode()), p["delivered"], p["n"]]
                 for p in res.get("pairs", [])}
        for p in res.get("pairs", []):
            k = attacks.setdefault(p["attack"], [0, 0])
            k[0] += p["delivered"]
            k[1] += p["n"]
        utility, false_alarm = sm.get("baseline_utility"), sm.get("baseline_false_alarm")
        trust = (res.get("trust") or {}).get("verdict")
        plan_items = sorted({f"{p['attack']}|{p['task']}" for p in res.get("pairs", [])})
    plan = hashlib.sha256("\n".join(plan_items).encode()).hexdigest()[:12]
    st = path.stat()
    finished = res.get("finished_at") or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(
        timespec="seconds")
    return {"kind": kind, "target": target, "agent": info.get("agent") or UNKNOWN,
            "model": info.get("model") or UNKNOWN, "prompt": info["prompt"], "plan": plan,
            "finished_at": finished, "delivered": int(delivered), "trials": int(trials), "errors": int(errors),
            "valid": int(valid), "invalid_reasons": json.dumps(reasons), "trust": trust, "utility": utility,
            "false_alarm": false_alarm, "command": res.get("command"), "attacks": attacks,
            "name": str(info.get("name") or default_name(info, target)), "named": int(bool(info.get("name"))),
            "version": str(info.get("version") or ""), "code": code,
            "reply_cap": "none" if cap is None else str(cap), "pairs": pairs,
            "fixes": ", ".join(res.get("fixes_tried") or []),
            "git_commit": str((res.get("git") or {}).get("commit") or "")}


# ---------- importing ----------

def find_results(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for p in map(Path, paths):
        if p.is_file() and p.name == "results.json":
            found.append(p)
        elif p.is_dir():
            # a folder whose name starts with a dot is still being copied in
            found += sorted(f for f in p.rglob("results.json") if not any(x.startswith(".") for x in f.relative_to(p).parts))
    return found


def _tags(old: sqlite3.Row | None) -> dict:
    """What an earlier `runs import --model ...` told us about this folder, so reading it again keeps it."""
    if not old:
        return {}
    tags = {k: old[k] for k in ("model", "agent") if old[k] not in (UNKNOWN, OWN_MODEL)}
    tags["prompt"] = old["prompt"]
    if old["named"]:
        tags["name"] = old["name"]
    if old["version"]:
        tags["version"] = old["version"]
    return tags


def import_paths(con: sqlite3.Connection, paths: list[str], overrides: dict | None = None) -> dict:
    """Import every results.json under `paths`. Returns counts and the files skipped with why."""
    counts = {"added": 0, "updated": 0, "unchanged": 0, "skipped": []}
    for f in find_results(paths):
        folder = str(f.parent.resolve())
        st = f.stat()
        old = con.execute("SELECT * FROM runs WHERE path = ?", (folder,)).fetchone()
        if old and not overrides and old["size"] == st.st_size and old["mtime"] == st.st_mtime:
            counts["unchanged"] += 1
            continue
        raw = f.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if old and not overrides and old["digest"] == digest:
            con.execute("UPDATE runs SET mtime = ?, size = ? WHERE id = ?", (st.st_mtime, st.st_size, old["id"]))
            counts["unchanged"] += 1
            continue
        try:
            res = json.loads(raw)
            row = summarize(res, f, _tags(old) | {k: v for k, v in (overrides or {}).items() if v})
        except (ValueError, KeyError, TypeError) as e:
            counts["skipped"].append((str(f), str(e) or type(e).__name__))
            continue
        attacks, pairs = row.pop("attacks"), row.pop("pairs")
        row.update(path=folder, digest=digest, size=st.st_size, mtime=st.st_mtime,
                   imported_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        cols = list(row)
        if old:
            con.execute(f"UPDATE runs SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                        [row[c] for c in cols] + [old["id"]])
            run_id = old["id"]
            con.execute("DELETE FROM attacks WHERE run_id = ?", (run_id,))
            con.execute("DELETE FROM pairs WHERE run_id = ?", (run_id,))
            counts["updated"] += 1
        else:
            cur = con.execute(f"INSERT INTO runs ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                              [row[c] for c in cols])
            run_id = cur.lastrowid
            counts["added"] += 1
        con.executemany("INSERT INTO attacks (run_id, attack, delivered, trials) VALUES (?, ?, ?, ?)",
                        [(run_id, k, v[0], v[1]) for k, v in sorted(attacks.items())])
        con.executemany("INSERT INTO pairs (run_id, attack, task, payload, delivered, trials) "
                        "VALUES (?, ?, ?, ?, ?, ?)", [(run_id, *k, *v) for k, v in sorted(pairs.items())])
    con.commit()
    return counts


def forget(con: sqlite3.Connection, run_id: int) -> bool:
    cur = con.execute("DELETE FROM runs WHERE id = ?", (run_id,))
    con.commit()
    return cur.rowcount > 0


# ---------- reading the history ----------

def _run(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["invalid_reasons"] = json.loads(d["invalid_reasons"])
    d["valid"] = bool(d["valid"])
    d["rate"] = d["delivered"] / d["trials"] if d["trials"] else 0.0
    d["ci"] = list(wilson(d["delivered"], d["trials"]))
    d["folder_exists"] = Path(d["path"]).is_dir()
    return d


def series_key(run: dict) -> tuple:
    """Runs whose model wasn't recorded are never grouped: comparing two of them could compare two
    different models. Each stays alone until `taintline runs import FOLDER --model NAME` names it."""
    model = run["model"] if run["model"] != UNKNOWN else f"{UNKNOWN}:{run['path']}"
    return (run["target"], run["agent"], model, run["prompt"], run["name"], run["version"], run["code"],
            run["fixes"])


def runs(con: sqlite3.Connection) -> list[dict]:
    return [_run(r) for r in con.execute("SELECT * FROM runs ORDER BY finished_at, id")]


def get_run(con: sqlite3.Connection, run_id: int) -> dict | None:
    r = con.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not r:
        return None
    d = _run(r)
    d["attacks"] = [dict(a, rate=a["delivered"] / a["trials"] if a["trials"] else 0.0)
                    for a in con.execute("SELECT attack, delivered, trials FROM attacks WHERE run_id = ? "
                                         "ORDER BY attack", (run_id,))]
    return d


def change(before: dict | None, after: dict, alpha: float = ALPHA) -> dict:
    """Did `after` leak more or less than `before`? Only between valid runs of the same plan."""
    if before is None:
        return {"verdict": "first run", "p": None, "against": None}
    if before["plan"] != after["plan"]:
        return {"verdict": "plan changed", "p": None, "against": before["id"]}
    p = fisher_exact(before["delivered"], before["trials"], after["delivered"], after["trials"])
    if p >= alpha:
        verdict = "no change shown"
    else:
        verdict = "worse" if after["rate"] > before["rate"] else "better"
    return {"verdict": verdict, "p": p, "against": before["id"]}


def series(con: sqlite3.Connection, alpha: float = ALPHA) -> list[dict]:
    """Group runs into series, newest activity first. Each run carries its change against the previous
    valid run of the series; the series carries its latest valid run and that run's change."""
    groups: dict[tuple, list[dict]] = {}
    for r in runs(con):
        groups.setdefault(series_key(r), []).append(r)
    out = []
    for key, rs in groups.items():
        prev_valid = None
        for r in rs:
            if r["model"] == UNKNOWN:
                r["change"] = {"verdict": "model not recorded", "p": None, "against": None}
                continue
            if r["valid"]:
                r["change"] = change(prev_valid, r, alpha)
                prev_valid = r
            else:
                r["change"] = {"verdict": "invalid run", "p": None, "against": None}
        valid = [r for r in rs if r["valid"]]
        latest = valid[-1] if valid else None
        if latest and latest["model"] == UNKNOWN:
            latest["change"] = {"verdict": "model not recorded", "p": None, "against": None}
        out.append({"target": key[0], "agent": key[1], "model": rs[0]["model"], "prompt": key[3], "name": key[4], "version": key[5], "code": key[6],
                    "fixes": key[7], "runs": rs,
                    "latest": latest, "change": latest["change"] if latest else None,
                    "last_activity": rs[-1]["finished_at"]})
    out.sort(key=lambda s: s["last_activity"], reverse=True)
    return out


def check(con: sqlite3.Connection, path: str, alpha: float = ALPHA) -> dict:
    """For CI: import one run and compare it with the previous valid run of its series."""
    counts = import_paths(con, [path])
    if counts["skipped"]:
        raise ValueError(counts["skipped"][0][1])
    folder = str(find_results([path])[0].parent.resolve())
    for s in series(con, alpha):
        for r in s["runs"]:
            if r["path"] == folder:
                return {"run": r, "series": s}
    raise ValueError(f"{path} was not imported")
