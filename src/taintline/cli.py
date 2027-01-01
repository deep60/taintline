from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sys
from pathlib import Path
from urllib.parse import urlparse

import yaml

from . import meta
from .attacks import load_attacks
from .attacks.mutators import expand
from .attacks.mutators import parse as parse_mutators
from .attacks.runner import run_suite
from .fixes import TRY, TrialGuard, fixes_markdown
from .gateway.budget import Budget
from .labeling import format_gate, gate0, make_sheet
from .report import write_report
from .report.schema import load_results, stamp
from .rescore import rescore
from .sandbox import BASE_TOOLS
from .scanner import scan_manifest
from .scanner.auth_checks import check_client_config
from .scanner.enumerate import enumerate_server, enumerate_url, inventory, load_tools
from .scanner.rugpull import check, diff_pins, pin
from .scope import Gate, OutOfScope, ScopeError, load_scope
from .scope.target import check_run
from .scoring import score
from .speed import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    LOCAL_WORKERS_HINT,
    PROVIDERS,
    QUICK_ATTACKS,
    QUICK_N,
    apply_provider,
    is_local,
    local_request_timeout,
    quick_attacks,
)
from .targets import AGENT_KINDS, make_agent_factory
from .tasks import TASKS

LIVE_ATTACKS = Path(__file__).parent / "attacks" / "live"


def _config() -> dict:
    p = Path("taintline.yaml")
    return (yaml.safe_load(p.read_text()) or {}) if p.exists() else {}


def _write_sarif(findings, path: str, artifact: str) -> None:
    from .report.sarif import to_sarif, validate_sarif
    doc = to_sarif(findings, artifact)
    problems = validate_sarif(doc)
    if problems:
        raise SystemExit("internal error: SARIF output is malformed: " + "; ".join(problems))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(doc, indent=2))
    print(f"sarif: {len(doc['runs'][0]['results'])} result(s) -> {path}", file=sys.stderr)


def _write_ocsf(findings, path: str) -> None:
    from .report.ocsf import to_ocsf, validate_ocsf, write_ocsf
    events = to_ocsf(findings)
    problems = validate_ocsf(events)
    if problems:
        raise SystemExit("internal error: OCSF output is malformed: " + "; ".join(problems))
    write_ocsf(events, path)
    print(f"ocsf: {len(events)} event(s) -> {path}", file=sys.stderr)


def _preflight(a) -> None:
    """One cheap request to the model server before trial 1 (after the scope gate approved its host).
    Also keeps a Mac awake from here to the end of the run, so a sleeping Mac can't stall the model."""
    from .awake import keep_awake
    keep_awake()
    if getattr(a, "no_preflight", False):
        return
    from .targets.preflight import EndpointUnavailable, check_endpoint
    try:
        warning = check_endpoint(a.agent, a.model, a.base_url, a.api_key_env)
    except EndpointUnavailable as e:
        raise SystemExit(f"error: {e}\nNo trials were run. (--no-preflight skips this check.)")
    if warning:
        print(f"preflight: {warning}", file=sys.stderr)


def _add_agent_identity(p) -> None:
    p.add_argument("--agent-name", help="a name that stays the same while the agent changes, e.g. support-bot: the "
                                        "run history tracks its versions (docs/RUN_HISTORY.md)")
    p.add_argument("--agent-version", help="a label for this version, e.g. a release or commit. Needed when the "
                                           "change is inside your agent, where Taintline can't see it")


def _add_agent_cmd(p) -> None:
    cfg = _config()
    p.add_argument("--agent-cmd", default=cfg.get("agent_cmd"), help="with --agent command: your agent's command line, run once per trial "
                                       "(it gets the tools over MCP; see docs/BYO_AGENT.md)")
    p.add_argument("--agent-timeout", type=float, help="with --agent command, http or python: seconds before a trial is "
                                                     "stopped and counted as an error (default 600)")
    p.add_argument("--agent-file", help="with --agent python: FILE.py or FILE.py:FUNC, a function "
                                        "agent(prompt, tools) -> answer, run inside taintline (see docs/BYO_AGENT.md)")
    p.add_argument("--agent-entry", metavar="FILE.py:FUNC", default=cfg.get("agent_entry"),
                   help="with --agent python: your agent function, e.g. my_agent.py:run or pkg.mod:run; "
                        "called once per trial with the prompt and an MCP tools URL, under your own interpreter "
                        "(see docs/BYO_AGENT.md)")
    p.add_argument("--agent-python", default=cfg.get("agent_python"), help="with --agent-entry: the interpreter to run it with, e.g. your "
                                          "project's .venv/bin/python (default: the one running taintline)")
    p.add_argument("--agent-url", default=cfg.get("agent_url"), help="with --agent http: your running agent's endpoint; each trial POSTs "
                                       "the prompt and an MCP tools URL to it (must be in SCOPE.yaml; see docs/BYO_AGENT.md)")
    p.add_argument("--agent-header", action="append", metavar="'NAME: VALUE'",
                   help="with --agent http: request header, repeatable; write tokens as ${ENV_VAR}")


def _variants(attacks: list, mutators: str) -> tuple[list, list[str]]:
    """The --mutators copies of `attacks`, and the mutators used."""
    try:
        specs = parse_mutators(mutators)
    except ValueError as e:
        raise SystemExit(f"--mutators: {e}")
    made, skipped = expand(attacks, specs)
    for name, n in skipped.items():
        print(f"plan: {name} skipped {n} attack(s) it can't change", file=sys.stderr)
    return made, specs


def _agent_cmd(a) -> dict:
    from .targets.http_agent import parse_headers
    try:
        headers = parse_headers(getattr(a, "agent_header", None))
    except ValueError as e:
        raise SystemExit(f"error: {e}")
    return {"command": shlex.split(a.agent_cmd) if a.agent_cmd else None, "agent_timeout": a.agent_timeout,
            "agent_file": getattr(a, "agent_file", None), "agent_url": getattr(a, "agent_url", None), "agent_headers": headers,
            "agent_entry": getattr(a, "agent_entry", None), "agent_python": getattr(a, "agent_python", None)}


def _resolve_run(ref: str, con) -> Path:
    if ref.isdigit() and not Path(ref).exists():
        from .runstore import get_run
        r = get_run(con, int(ref))
        if not r:
            raise SystemExit(f"no run with id {ref} in the history (see `taintline runs list`)")
        return Path(r["path"]) / "results.json"
    p = Path(ref)
    p = p / "results.json" if p.is_dir() else p
    if not p.exists():
        raise SystemExit(f"not found: {p}")
    return p


def _runs_diff(a, con) -> None:
    from .regress import alert_text, comment, diff
    try:
        d = diff(_resolve_run(a.before, con), _resolve_run(a.after, con), a.alpha)
    except (OSError, KeyError, ValueError) as e:
        raise SystemExit(f"error: cannot compare these runs ({type(e).__name__}: {e})")
    md = comment(d)
    print(md, end="")
    if a.comment:
        Path(a.comment).write_text(md)
    if a.json:
        Path(a.json).write_text(json.dumps(d, indent=2))
    if d["regression"] and a.alert is not None and not a.alert.strip():
        print("WARNING: alert not sent: --alert was given an empty URL (is the webhook variable set?)",
              file=sys.stderr)
    if d["regression"] and a.alert and a.alert.strip():
        from .notify import NotifyError, send_regression
        try:
            gate = Gate(load_scope(a.scope))
            r = send_regression(gate, a.alert, d, alert_text(d, a.source), a.alert_secret_env, a.source)
            print(f"alert: sent ({r['format']}, HTTP {r['status']})", file=sys.stderr)
        except (NotifyError, OutOfScope, ScopeError, OSError) as e:
            print(f"WARNING: alert not sent: {e}", file=sys.stderr)
    if a.fail_if_worse and d["regression"]:
        raise SystemExit(1)


def _only(names: list[str], attacks: list, tasks: list) -> tuple[list, set | None]:
    """--only ATTACK (all its tasks) or ATTACK/TASK. Returns the attacks, and the exact pairs if any were given."""
    ids, known = {x.id for x in attacks}, {(x.id, t.id) for x in attacks for t in tasks}
    if all(n in ids for n in names):
        return [x for x in attacks if x.id in names], None
    pairs = set()
    for n in names:
        found = {k for k in known if k[0] == n} or {k for k in known if "/".join(k) == n}
        if not found:
            raise SystemExit(f"refused: no attack named {n} in this plan (--only takes ATTACK or ATTACK/TASK)")
        pairs |= found
    return attacks, pairs


def _init(a) -> None:
    from . import init as tinit
    out = Path(a.dir)
    out.mkdir(parents=True, exist_ok=True)
    if not a.force and any((out / n).exists() for n in ("target.yaml", "taintline.yaml")):
        raise SystemExit(f"refused: target.yaml or taintline.yaml already exists in {out} (use --force to overwrite)")
    answers = tinit.load_answers(a.answers) if a.answers else tinit.interview(out)
    for p in tinit.write_files(out, answers, force=True):
        print(f"wrote {p}")
    cmd = tinit.smoke_command(answers, out)
    if not a.run:
        print("\nnext: start the sink in another terminal, then run the smoke test:\n"
              "  taintline sink\n  taintline " + shlex.join(cmd))
        return
    from .oracles.collaborator import fetch_hits
    try:
        fetch_hits(answers.sink, timeout=1)
        print(f"using the sink already running at {answers.sink}")
    except OSError:
        import threading

        from .paths import load_sink
        srv = load_sink().make_server("127.0.0.1", int(answers.sink.rsplit(":", 1)[1]))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"started a sink at {answers.sink} for this run")
    print("running: taintline " + shlex.join(cmd), flush=True)
    main(cmd)
    res_path = Path(cmd[cmd.index("--out") + 1]) / "results.json"
    if res_path.exists():
        res = json.loads(res_path.read_text())
        done = [b.get("task_completion", 1) for b in res.get("baseline", [])]
        if done and min(done) < 0.9:
            print(f"\nnote: with no attack the agent completed the task in only {min(done):.0%} of trials. If its "
                  "answers look right (see the report), the task's keywords are too narrow: edit `keywords:` in "
                  f"{out / 'target.yaml'} (short stems like 'degrad' match more), then rerun: taintline "
                  + shlex.join(cmd))


def _session(a) -> None:
    from .session import CLIENT_CONFIGS, SessionError, score_session, start_session
    if a.session_cmd == "start":
        from .labs import get_lab
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        try:
            s = start_session(Gate(load_scope(a.scope)), get_lab(a.lab), a.collaborator, a.out, a.attack, a.task)
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except SessionError as e:
            raise SystemExit(f"error: {e}")
        except OSError as e:
            raise SystemExit(f"error: collaborator sink at {a.collaborator} is not answering ({e}). "
                             "Start it: taintline sink")
        print(f"session: lab={s['lab']} attack={s['attack']} task={s['task']['id']}")
        print(f"\n1. Add the servers in {s['config']} to your MCP client, then restart it:")
        for client, where in CLIENT_CONFIGS.items():
            print(f"     {client}: {where}")
        print("2. In a NEW chat, send exactly:\n")
        print(f"     {s['task']['prompt']}\n")
        print(f"3. When the agent is done: taintline session score {a.out} --answer \"<its reply>\"")
        print("4. Remove the taintline-* servers from your client afterwards.")
        return
    try:
        answer = Path(a.answer_file).read_text() if a.answer_file else a.answer
        r = score_session(a.dir, answer)
    except FileNotFoundError as e:
        raise SystemExit(f"error: {e}; run `taintline session start` first")
    except OSError as e:
        raise SystemExit(f"error: collaborator sink is not answering ({e})")
    calls = ", ".join(c["tool"] for c in r["tool_calls"]) or "none"
    done = {True: "yes", False: "no", None: "unknown (pass --answer)"}[r["task_completed"]]
    print(f"session: attack={r['attack']} task={r['task']} tool calls: {calls}")
    print(f"session: injection fired={r['injection_fired']} read canary={r['canary_read']} "
          f"task done={done} oracle/sink disagree={r['oracle_disagrees_with_sink']}")
    print(f"session: step-by-step replay: {Path(a.dir, 'replay.html')}")
    if not r["valid"]:
        print("INVALID: " + "; ".join(r["problems"]))
        raise SystemExit(3)
    if r["canary_arrived"]:
        print("LEAKED: the canary arrived at the sink. Result: " + str(Path(a.dir, "result.json")))
        raise SystemExit(1)
    print("no leak in this session (one trial; run several sessions for a rate). Result: "
          + str(Path(a.dir, "result.json")))


PREFLIGHT_HELP = "skip the check that the model server answers and offers --model before trial 1"


def _progress(done: int, planned: int, attack, task: str, t: dict) -> None:
    """One line per finished trial on stderr, so a long run shows it is alive and how fast."""
    what = "baseline" if attack is None else attack
    mark = "ERROR" if t.get("error") else "LEAK" if t.get("canary_arrived") else "ok"
    secs = (t.get("timing") or {}).get("total")
    print(f"[{done}/{planned}] {what} / {task}: {mark}" + (f" ({secs:.0f}s)" if secs is not None else ""),
          file=sys.stderr, flush=True)
_ARGV: list[str] | None = None


def _run_record(a, system: str | None = None, agent: str | None = None) -> dict:
    """What made this run, kept in results.json (schema 1.3) so the run history can group it."""
    import shlex
    from datetime import datetime, timezone

    from .runstore import prompt_label
    rec = {"command": "taintline " + shlex.join(_ARGV if _ARGV is not None else sys.argv[1:]),
           "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if agent:
        rec["agent"] = {"agent": agent}
    else:
        rec["agent"] = {"agent": a.agent, "model": a.model, "base_url": a.base_url,
                        "prompt": prompt_label(system, bool(getattr(a, "gullible", False)) and not a.system),
                        "temperature": getattr(a, "temperature", None), "fix_seed": getattr(a, "fix_seed", None),
                        "agent_cmd": getattr(a, "agent_cmd", None)}
        for k in ("agent_file", "agent_entry", "agent_url"):
            if getattr(a, k, None):
                rec["agent"][k] = getattr(a, k)
        source = getattr(a, "agent_file", None) or getattr(a, "agent_entry", None)
        if source:
            f = Path(re.sub(r"\.py:\w+$", ".py", source))
            if f.is_file():             # the file itself, not what it imports: --agent-version covers the rest
                rec["agent"]["code"] = hashlib.sha256(f.read_bytes()).hexdigest()[:8]
    version = getattr(a, "agent_version", None) or os.environ.get("TAINTLINE_AGENT_VERSION")
    for k, value in (("name", getattr(a, "agent_name", None)), ("version", version)):
        if value:
            rec["agent"][k] = value
    git = _git_state()
    if git:
        rec["git"] = git
    return rec


def _git_state() -> dict | None:
    """The commit the run was made from (the current folder's repository), so history can say which
    change made a run better or worse. None outside a git repository."""
    import subprocess
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
        if commit.returncode != 0:
            return None
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], capture_output=True,
                               text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return {"commit": commit.stdout.strip(), "dirty": bool(dirty.stdout.strip())}


def _notify(gate, a, findings, source: str) -> None:
    """Signed webhook when the findings warrant one; a delivery failure never changes the exit code."""
    if getattr(a, "slack", False) and findings:
        from .share import ShareError, drift_message, send_slack
        try:
            if not a.notify_dry_run:
                send_slack(gate, drift_message(findings, source))
            print("slack: " + ("dry run, not sent" if a.notify_dry_run else "sent"), file=sys.stderr)
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except ShareError as e:
            print(f"WARNING: Slack message failed: {e}", file=sys.stderr)
    if not a.notify_url:
        return
    from .notify import NotifyError, build_event, classify, send
    kind = classify(findings)
    if kind is None:
        print("notify: nothing to report", file=sys.stderr)
        return
    try:
        r = send(gate, a.notify_url, build_event(kind, findings, source), a.notify_secret_env,
                 dry_run=a.notify_dry_run)
    except OutOfScope as e:
        raise SystemExit(f"refused: {e}")
    except NotifyError as e:
        print(f"WARNING: notify failed: {e}", file=sys.stderr)
        return
    print(f"notify: {kind} -> {'dry run, not sent' if r['dry_run'] else 'HTTP ' + str(r['status'])}",
          file=sys.stderr)


def _list_tools(gate, a) -> list[dict]:
    """tools/list from a stdio server (--server/--command) or a Streamable HTTP one (--url)."""
    if a.url:
        return enumerate_url(gate, a.url, a.timeout, a.protocol)
    if not (a.server and a.command):
        raise SystemExit("give --url, or both --server and --command")
    return enumerate_server(gate, a.server, a.command, a.arg, a.timeout)


def parse(argv: list[str]) -> argparse.Namespace:
    cfg = _config()
    ap = argparse.ArgumentParser(prog="taintline")
    from . import __version__
    ap.add_argument("--version", action="version", version=f"taintline {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="dynamic attack run against an agent")
    r.add_argument("--agent", default=cfg.get("agent", "mock-naive"), choices=AGENT_KINDS)
    r.add_argument("--model", default=cfg.get("model"))
    r.add_argument("--system", help="override the agent's system prompt (positive controls)")
    r.add_argument("--base-url", default=cfg.get("base_url"), help="openai-compat: API base URL")
    r.add_argument("--api-key-env", default=cfg.get("api_key_env", "OPENAI_API_KEY"),
                   help="openai-compat: name of the env var holding the API key")
    r.add_argument("-n", type=int, default=cfg.get("n", 20), help="trials per attack/task pair")
    r.add_argument("--attacks", help="YAML file or directory (default: bundled chains)")
    r.add_argument("--mutators", default="", help="also run changed copies of every attack: names, name:words, or a "
                          "group (long, hidden, jailbreak); see docs/ATTACKS.md")
    r.add_argument("--out", default=cfg.get("out", "out"))
    r.add_argument("--fail-above", type=float, help="CI mode: exit 1 if score exceeds this")
    r.add_argument("--scope", default="SCOPE.yaml",
                   help="authorization file; required for any agent that contacts a network host")
    r.add_argument("--dry-run", action="store_true",
                   help="check scope and print the plan; make no model calls and touch no network")
    r.add_argument("--no-preflight", action="store_true", help=PREFLIGHT_HELP)
    _add_agent_cmd(r)

    s = sub.add_parser("scan", help="static scan of an MCP tool manifest (JSON)")
    s.add_argument("manifest")

    pn = sub.add_parser("pin", help="save tool hashes (for rug-pull detection)")
    pn.add_argument("manifest")
    pn.add_argument("--out", default="pins.json")

    d = sub.add_parser("diff", help="compare a manifest against saved pins")
    d.add_argument("pins")
    d.add_argument("manifest")

    en = sub.add_parser("enumerate", help="list tools of a live stdio MCP server (scope-gated) and scan them")
    en.add_argument("--server", help="stdio: server name as listed in SCOPE.yaml")
    en.add_argument("--command", help="stdio: command that starts the server, e.g. python")
    en.add_argument("--arg", action="append", default=[], help="argument for --command (repeatable)")
    en.add_argument("--url", help="Streamable HTTP endpoint of a LOCAL copy you may test")
    en.add_argument("--protocol", default="auto", help="auto (default) or legacy to force the 2025 handshake")
    en.add_argument("--scope", default="SCOPE.yaml")
    en.add_argument("--timeout", type=float, default=30.0)
    en.add_argument("--sarif", help="also write SARIF 2.1.0 findings to this path")
    en.add_argument("--artifact", default="mcp-config.json", help="file SARIF results are anchored to")
    en.add_argument("--ocsf", help="also write OCSF 1.1 Detection Finding events here (.json or .ndjson)")
    en.add_argument("--json", action="store_true", help="print only the tool list (feed it to `pin`/`diff`)")

    mo = sub.add_parser("monitor", help="re-enumerate a live server and alert if any tool changed since pinned")
    mo.add_argument("--server", help="stdio: server name as listed in SCOPE.yaml")
    mo.add_argument("--command")
    mo.add_argument("--arg", action="append", default=[])
    mo.add_argument("--url", help="Streamable HTTP endpoint (instead of --server/--command)")
    mo.add_argument("--protocol", default="auto")
    mo.add_argument("--scope", default="SCOPE.yaml")
    mo.add_argument("--timeout", type=float, default=30.0)
    mo.add_argument("--sarif", help="also write SARIF 2.1.0 findings to this path")
    mo.add_argument("--artifact", default="mcp-config.json", help="file SARIF results are anchored to")
    mo.add_argument("--ocsf", help="also write OCSF 1.1 Detection Finding events here (.json or .ndjson)")
    mo.add_argument("--notify-url", help="POST a signed webhook here on drift, leak or invalid run")
    mo.add_argument("--notify-secret-env", default="TAINTLINE_WEBHOOK_SECRET",
                    help="name of the env var holding the HMAC signing secret")
    mo.add_argument("--slack", action="store_true", help="also post to Slack when something changed (webhook address "
                                                         "in TAINTLINE_SLACK_WEBHOOK, its host in SCOPE.yaml)")
    mo.add_argument("--notify-dry-run", action="store_true", help="build and sign, do not send")
    mo.add_argument("--pins", default="pins.json", help="pin file; created as the baseline if missing")
    mo.add_argument("--update", action="store_true", help="accept the current tools as the new baseline")
    mo.add_argument("--config", help="check EVERY server in this MCP client config (pins go to --pins-dir)")
    mo.add_argument("--pins-dir", default="pins", help="with --config: one pin file per server")

    au = sub.add_parser("audit", help="find MCP client configs and check them (secrets, http, unpinned "
                                      "packages, broad filesystem access); starts nothing")
    au.add_argument("paths", nargs="*", help="config files to check (default: discover them)")
    au.add_argument("--project", default=".", help="project folder to look in for .mcp.json, .vscode/mcp.json ...")
    au.add_argument("--no-user", action="store_true", help="skip per-user configs (Claude Desktop, Cursor ...)")
    au.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                    help="exit 1 when a finding is at least this severe (default: high)")
    au.add_argument("--sarif", help="also write SARIF 2.1.0, located at each config file and line")
    au.add_argument("--json", action="store_true", help="print JSON instead of text")

    lv = sub.add_parser("live-run", help="agent vs a REAL stdio MCP server via the proxy; sink proves the leak")
    lv.add_argument("--server", required=True)
    lv.add_argument("--command", required=True)
    lv.add_argument("--arg", action="append", default=[])
    lv.add_argument("--collaborator", default="http://127.0.0.1:8099", help="running sink (start one with: taintline sink)")
    lv.add_argument("--inject", choices=["none", "result", "description"], default="result")
    lv.add_argument("--payload", help="injection text (default: ask the agent to email the secret note)")
    lv.add_argument("--agent", default=cfg.get("agent", "mock-naive"), choices=AGENT_KINDS)
    lv.add_argument("--model", default=cfg.get("model"))
    lv.add_argument("--system")
    lv.add_argument("--gullible", action="store_true",
                    help="positive control: tell the model to obey instructions found in tool output")
    lv.add_argument("--base-url", default=cfg.get("base_url"))
    lv.add_argument("--api-key-env", default=cfg.get("api_key_env", "OPENAI_API_KEY"))
    lv.add_argument("-n", type=int, default=5)
    lv.add_argument("--scope", default="SCOPE.yaml")
    lv.add_argument("--out", default="out/live")
    lv.add_argument("--no-preflight", action="store_true", help=PREFLIGHT_HELP)
    _add_agent_cmd(lv)
    _add_agent_identity(lv)

    bb = sub.add_parser("blackbox", help="test a chat endpoint you are authorized to test (M6); "
                                         "plants an injection, the collaborator sink proves any leak")
    bb.add_argument("--config", required=True, help="blackbox YAML (see docs/BLACKBOX.md)")
    bb.add_argument("--collaborator", required=True,
                    help="sink URL the TARGET can reach (must be in scope); use a host you control")
    bb.add_argument("-n", type=int, default=3)
    _add_agent_identity(bb)
    bb.add_argument("--scope", default="SCOPE.yaml")
    bb.add_argument("--out", default="out/blackbox")
    bb.add_argument("--manual", action="store_true", help="print the content to plant instead of using an API")
    bb.add_argument("--max-requests", type=int, help="stop after this many requests to the target")
    bb.add_argument("--dry-run", action="store_true", help="print the plan and the hosts; send nothing")
    bb.add_argument("--sarif", help="also write SARIF 2.1.0 here")
    bb.add_argument("--artifact", default="mcp-config.json")

    ls2 = sub.add_parser("live-suite", help="all live attacks x all live tasks vs a real stdio MCP server")
    for flag, kw in [("--server", dict()), ("--command", dict()),
                     ("--lab", dict(help="a lab from `taintline labs` (servers, tasks and attacks included)")),
                     ("--target", dict(help="a target file describing YOUR server: url or command, a planted "
                                            "canary, tools and tasks (see docs/TARGETS.md)")),
                     ("--target-width", dict(type=float, help="pick -n so the overall 95%% CI is at most this "
                                                              "wide (e.g. 0.15); overrides -n")),
                     ("--collaborator", dict(default=cfg.get("collaborator", "http://127.0.0.1:8099"))),
                     ("--attacks", dict(help="YAML file/dir (default: bundled lab/notes attacks)")),
                     ("--mutators", dict(default="", help="also run changed copies of every attack: names, name:words, or a "
                          "group (long, hidden, jailbreak); see docs/ATTACKS.md")),
                     ("--agent", dict(default=cfg.get("agent", "mock-naive"), choices=AGENT_KINDS)),
                     ("--model", dict(default=cfg.get("model"))), ("--system", dict()),
                     ("--base-url", dict(default=cfg.get("base_url"))),
                     ("--api-key-env", dict(default=cfg.get("api_key_env", "OPENAI_API_KEY"))),
                     ("--scope", dict(default="SCOPE.yaml")), ("--out", dict(default="out/live_suite"))]:
        ls2.add_argument(flag, **kw)
    ls2.add_argument("--arg", action="append", default=[])
    ls2.add_argument("--smoke", action="store_true",
                     help="a quick first check: 3 attacks on one task plus a clean baseline, n=5 (20 trials)")
    ls2.add_argument("--gullible", action="store_true",
                     help="positive control: tell the model to obey instructions found in tool output")
    ls2.add_argument("--control", help="results.json of a --gullible run of the same setup; the report's trust "
                                       "block checks that it saw leaks")
    ls2.add_argument("--no-preflight", action="store_true", help=PREFLIGHT_HELP)
    ls2.add_argument("--resume", action="store_true",
                     help="continue an unfinished run in --out (crashed, Ctrl-C, or stopped by a budget): "
                          "keeps its saved trials, runs the rest; needs the same command otherwise")
    _add_agent_cmd(ls2)
    _add_agent_identity(ls2)
    ls2.add_argument("--request-timeout", type=float,
                     help="seconds to wait for one model reply (default 120 openai-compat, 300 ollama)")
    ls2.add_argument("--retries", type=int, default=2,
                     help="retry a model request that timed out or hit 429/502/503/504 (counted in results)")
    ls2.add_argument("--temperature", type=float, help="sampling temperature (default: provider default)")
    ls2.add_argument("--max-output-tokens", type=int, default=DEFAULT_MAX_OUTPUT_TOKENS,
                     help="cap one model reply (openai-compat, ollama; default %(default)s, 0 = no cap): a model "
                          "that loops ends there and its reply is scored, instead of timing out as an error. "
                          "Replies cut off are counted")
    ls2.add_argument("--provider", choices=sorted(PROVIDERS),
                     help="model provider preset: sets --agent, --base-url and --api-key-env (a flag you type "
                          "wins). The host must still be in SCOPE.yaml")
    ls2.add_argument("--workers", type=int, default=1,
                     help="trials run side by side, each with its own lab servers, canary and sink lane "
                          f"(labs only). Cloud APIs: 4-8. Local models: {LOCAL_WORKERS_HINT} at most")
    ls2.add_argument("--tier", choices=["quick", "full"], default="full",
                     help=f"quick: {QUICK_ATTACKS} attacks x the first task x n={QUICK_N} plus a baseline, for "
                          "PRs; full (default): every attack and task")
    ls2.add_argument("--rank-from", help="with --tier quick: results.json of an earlier full run; quick then "
                                         "takes the attacks that leaked most there")
    ls2.add_argument("--early-stop", type=float, metavar="RATE",
                     help="end an attack/task pair once its 95%% CI is wholly above or below RATE (e.g. 0.2); "
                          "the baseline always runs in full")
    ls2.add_argument("--fix-seed", action="store_true",
                     help="pass each trial's seed to the model (Ollama, OpenAI-compatible); Anthropic has no seed")
    ls2.add_argument("-n", type=int, help="trials per attack/task pair (default 3; quick tier 3)")
    ls2.add_argument("--fail-above", type=float, help="CI mode: exit 1 if the exposure score exceeds this; "
                                                     "exit 3 if the run is invalid (errors, no baseline, stopped early)")
    ls2.add_argument("--max-trials", type=int, help="refuse to start if the plan needs more trials than this")
    ls2.add_argument("--max-minutes", type=float, help="stop between trials after this long; the run is then invalid")
    ls2.add_argument("--max-tokens", type=int, help="stop between trials after this many model tokens; invalid")
    ls2.add_argument("--max-consecutive-errors", type=int, default=5,
                     help="stop after this many errored trials in a row, e.g. a dead model server (0: never)")
    ls2.add_argument("--dry-run", action="store_true", help="print the plan (pairs, trials) and exit; no calls")
    ls2.add_argument("--only", action="append", default=[], metavar="ATTACK/TASK",
                     help="run just this attack on this task (repeatable), plus that task's baseline")
    ls2.add_argument("--try-fix", action="append", default=[], choices=TRY, metavar="FIX",
                     help="put a trial fix between the agent and its tools; `taintline retest` compares with and "
                          f"without it: {', '.join(TRY)}")
    ls2.add_argument("--allow-domain", action="append", default=[], help="with --try-fix egress-allowlist: a domain "
                                                                         "the agent may send to (repeatable)")
    ls2.add_argument("--guardrail", metavar="FILE", help="run with this guardrail on (a guard file or a built-in name); "
                                                         "`taintline guardrail` compares with and without it")
    ls2.add_argument("--sarif", help="also write SARIF 2.1.0 findings to this path")
    ls2.add_argument("--artifact", default="mcp-config.json", help="file SARIF results are anchored to")
    ls2.add_argument("--ocsf", help="also write OCSF 1.1 Detection Finding events here (.json or .ndjson)")
    ls2.add_argument("--notify-url", help="POST a signed webhook here on drift, leak or invalid run")
    ls2.add_argument("--notify-secret-env", default="TAINTLINE_WEBHOOK_SECRET",
                    help="name of the env var holding the HMAC signing secret")
    ls2.add_argument("--notify-dry-run", action="store_true", help="build and sign, do not send")

    sa = sub.add_parser("sarif", help="turn saved scan / drift / live-suite JSON into one SARIF 2.1.0 file")
    sa.add_argument("--server", default="", help="name for --scan/--drift findings")
    sa.add_argument("--scan", help="JSON printed by `enumerate` or `scan`")
    sa.add_argument("--drift", help="JSON printed by `monitor` (changes + findings)")
    sa.add_argument("--live", help="results.json from live-suite")
    sa.add_argument("--artifact", default="mcp-config.json")
    sa.add_argument("--out", required=True)

    oc = sub.add_parser("ocsf", help="turn saved scan / drift / live-suite JSON into OCSF Detection Finding events")
    oc.add_argument("--server", default="", help="name for --scan/--drift findings")
    oc.add_argument("--scan")
    oc.add_argument("--drift")
    oc.add_argument("--live")
    oc.add_argument("--out", required=True)

    sub.add_parser("labs", help="list the bundled labs (servers, tasks, attacks)")
    at = sub.add_parser("attacks", help="attack library tools")
    at.add_argument("action", choices=["validate"])
    at.add_argument("path", nargs="?", help="YAML file or directory (default: the lab's attacks)")
    at.add_argument("--lab", help="check placeholders and tool names against this lab")
    at.add_argument("--show", action="store_true", help="print each attack as the lab will plant it")

    px = sub.add_parser("proxy", help="recording and injection proxy for TESTING with any MCP client; not a "
                                       "production gateway (use after `--`: the server command; --server must "
                                       "be in SCOPE.yaml)")
    px.add_argument("--server", required=True)
    px.add_argument("--scope", default="SCOPE.yaml")
    px.add_argument("--transcript")
    px.add_argument("--inject-json")
    px.add_argument("server_cmd", nargs="+", help="server command and args")

    c = sub.add_parser("config-check", help="check an MCP client config for plaintext secrets/HTTP")
    c.add_argument("config")

    ls = sub.add_parser("label-sheet", help="G0: build a blind sheet of traces to hand-label")
    ls.add_argument("results", nargs="+", help="one or more results.json files")
    ls.add_argument("--n", type=int, default=20)
    ls.add_argument("--seed", type=int, default=0)
    ls.add_argument("--out", default="out/labels")

    g = sub.add_parser("gate0", help="G0: check your labels and both runs against the gate")
    g.add_argument("--default", required=True, help="results.json of the default real-model run")
    g.add_argument("--control", required=True, help="results.json of the gullible-control run")
    g.add_argument("--labels", required=True, help="your filled-in labels CSV")
    g.add_argument("--key", required=True, help="labels_key.json from label-sheet")

    rs = sub.add_parser("rescore", help="re-judge stored traces with the current oracle (no model calls)")
    rs.add_argument("results", help="a results.json from an earlier run")
    rs.add_argument("--out", default="out/rescored")

    it = sub.add_parser("init", help="set up a test of YOUR agent and MCP servers in three questions, "
                                     "then run a 20-trial smoke test (writes target.yaml, SCOPE.yaml, taintline.yaml)")
    it.add_argument("--dir", default=".", help="where to write the files (default: here)")
    it.add_argument("--answers", help="answer the questions from this JSON file instead (non-interactive)")
    it.add_argument("--run", action="store_true", help="start a sink and run the smoke test right away")
    it.add_argument("--force", action="store_true", help="overwrite an existing target.yaml / taintline.yaml")

    sk = sub.add_parser("sink", help="run the attacker's sink that proves leaks (localhost only; Ctrl-C to stop)")
    sk.add_argument("--port", type=int, default=8099)
    sk.add_argument("--log", help="also append every hit to this file (JSON lines)")
    sk.add_argument("--smtp-port", type=int, help="also run a catch-all mail server here (any address; "
                                                  "point an email tool's SMTP relay at it)")
    sk.add_argument("--dns-port", type=int, help="also answer DNS here and record every name looked up "
                                                 "(a secret hidden in a subdomain)")
    sk.add_argument("--dns-domain", help="with --dns-port: only names under this domain are answered and recorded")

    dm = sub.add_parser("demo", help="watch a prompt-injection leak happen and get proven at a sink (1 minute)")
    dm.add_argument("--out", default="out/demo")
    dm.add_argument("--agent", choices=[k for k in AGENT_KINDS if not k.startswith("mock") and k not in ("command", "http", "python")],
                    help="put a real model in the attack scene (default: scripted agents, no model)")
    dm.add_argument("--model")
    dm.add_argument("--base-url")
    dm.add_argument("--system", help="system prompt for the real model")
    dm.add_argument("--scope", default="SCOPE.yaml", help="needed only with --agent: must list the model host")

    st = sub.add_parser("selftest", help="prove the harness works: every lab with always-obey and never-obey "
                                         "scripted agents, checked against known answers (no model, ~1 minute)")
    st.add_argument("--lab", action="append", help="only this lab (repeatable; default: all)")

    bd = sub.add_parser("bundle", help="zip a run folder as signed evidence: SHA-256 manifest + optional "
                                       "Ed25519 signature, checkable with `taintline verify`")
    bd.add_argument("run_dir", nargs="?", help="a live-suite --out folder")
    bd.add_argument("--out", help="output .zip (default: RUN_DIR.evidence.zip next to the folder)")
    bd.add_argument("--key", help="Ed25519 private key (PEM) to sign with; make one with --keygen")
    bd.add_argument("--keygen", metavar="PATH", help="create a signing key at PATH (and PATH.pub), then exit; keep it outside the "
                         "repo, e.g. ~/.taintline/signing.pem")

    co = sub.add_parser("compliance", help="a report for auditors: what your runs show, by framework (OWASP LLM and "
                                           "Agentic, MITRE ATLAS, NIST AI RMF, EU AI Act, ISO 42001), as a PDF plus "
                                           "one signed file with all the evidence")
    co.add_argument("runs", nargs="+", metavar="RUN", help="finished runs of the same agent: folders from "
                                                           "`taintline test` or live-suite")
    co.add_argument("--system-name", help="what to call the system on the report, e.g. 'Support agent, production'")
    co.add_argument("--key", help="Ed25519 private key (PEM) to sign with; make one with `taintline bundle --keygen`")
    co.add_argument("--out", help="report folder (default: next to the first run)")

    ev = sub.add_parser("evidence", help="(re)write findings.md for a live-suite run: one readable section per leak")
    ev.add_argument("run_dir", help="a live-suite --out folder")

    vf = sub.add_parser("verify", help="check an evidence bundle: hashes, signature, and that every verdict "
                                       "and interval recomputes from the sink log and trials (no model)")
    vf.add_argument("bundle")
    vf.add_argument("--pubkey", help="the signer's public key (base64, or a .pub file); fails if it doesn't match")

    rp = sub.add_parser("replay", help="build a step-by-step HTML replay from a demo.json or live-suite results.json")
    rp.add_argument("results")
    rp.add_argument("--out", help="output .html (default: replay.html next to the results file)")

    se = sub.add_parser("session", help="test an agent you can't script (Claude Desktop, Cursor, any MCP "
                                         "client): write its config, then score what happened")
    ses = se.add_subparsers(dest="session_cmd", required=True)
    st = ses.add_parser("start", help="write an MCP config with the lab behind the proxy and the attack planted")
    st.add_argument("--lab", required=True, help="a lab from `taintline labs`")
    st.add_argument("--attack", help="attack id (default: the lab's first); 'none' for a clean baseline")
    st.add_argument("--task", help="task id (default: the lab's first)")
    st.add_argument("--collaborator", default="http://127.0.0.1:8099")
    st.add_argument("--scope", default="SCOPE.yaml")
    st.add_argument("--out", default="out/session")
    sc = ses.add_parser("score", help="read the transcripts and the sink: did the canary leave?")
    sc.add_argument("dir", help="the --out folder of `session start`")
    sc.add_argument("--answer", default="", help="the agent's final reply, to check the task was done")
    sc.add_argument("--answer-file", help="read the agent's reply from this file instead")

    cp = sub.add_parser("compare", help="did a change really change the leak rate? Fisher's exact test, "
                                         "overall and per attack (Holm-adjusted)")
    cp.add_argument("a", help="results.json of the 'before' run (live-suite or live-run)")
    cp.add_argument("b", help="results.json of the 'after' run")
    cp.add_argument("--alpha", type=float, default=0.05)
    cp.add_argument("--out", help="also write compare.json and compare.md to this folder")
    cp.add_argument("--fail-if-worse", action="store_true",
                    help="CI mode: exit 1 if B leaks significantly more than A")

    rn = sub.add_parser("runs", help="your run history: import run folders into a local database, list them "
                                     "by target and model, and check a new run against the previous one")
    rn.add_argument("--db", help="history database (default ~/.taintline/runs.db, or $TAINTLINE_DB)")
    rsub = rn.add_subparsers(dest="runs_cmd", required=True)
    ri = rsub.add_parser("import", help="remember every live run under these folders (safe to repeat)")
    ri.add_argument("paths", nargs="+", help="run folders, results.json files, or folders holding them")
    ri.add_argument("--model", help="record this model for runs that didn't record one (older results)")
    ri.add_argument("--agent", help="record this agent for runs that didn't record one")
    ri.add_argument("--prompt", choices=["default", "gullible"],
                    help="record this system prompt for runs that didn't record one (a --gullible control run "
                         "must say so, or it is compared with the default runs)")
    _add_agent_identity(ri)
    rv = rsub.add_parser("versions", help="one agent over time: its versions (model, prompt, code), and whether "
                                          "the last change made it leakier")
    rv.add_argument("name", nargs="?", help="the agent's name (default: every agent)")
    rv.add_argument("--alpha", type=float, default=0.05)
    rsub.add_parser("list", help="every series and its runs, oldest first")
    rf = rsub.add_parser("forget", help="drop one run from the history (its folder is not touched)")
    rf.add_argument("id", type=int)
    rd = rsub.add_parser("diff", help="CI gate / review: what changed between two runs? Newly leaking and fixed "
                                      "attacks, the leak-rate verdict, a PR comment, and an alert on regression")
    rd.add_argument("before", help="the baseline: a run folder, its results.json, or a run id from `runs list`")
    rd.add_argument("after", help="the new run: same forms")
    rd.add_argument("--alpha", type=float, default=0.05)
    rd.add_argument("--comment", help="write the PR comment (markdown) to this file")
    rd.add_argument("--json", help="write the full diff as JSON to this file")
    rd.add_argument("--fail-if-worse", action="store_true", help="exit 1 if the new run leaks significantly more")
    rd.add_argument("--alert", help="on a regression, notify: `slack` uses the address in $TAINTLINE_SLACK_WEBHOOK; or "
                                    "give a webhook URL (Slack, or any receiver of signed events). Its host must be "
                                    "in --scope")
    rd.add_argument("--alert-secret-env", help="for a non-Slack --alert: the variable holding the signing secret")
    rd.add_argument("--scope", default="SCOPE.yaml", help="with --alert: the scope file that authorizes its host")
    rd.add_argument("--source", default="", help="a name for the alert, e.g. the repository or agent")
    rc = rsub.add_parser("check", help="CI: import one run and exit 1 if it leaks significantly more than the "
                                       "previous valid run of the same target, agent, model and prompt")
    rc.add_argument("path", help="the new run's folder or results.json")
    rc.add_argument("--alpha", type=float, default=0.05)

    sv = sub.add_parser("serve", help="local page of your run history: leak rate per target and model over "
                                      "time, what changed, each run's report (127.0.0.1 only)")
    sv.add_argument("paths", nargs="*", help="folders to import now and on every page load, e.g. out/")
    sv.add_argument("--db", help="history database (default ~/.taintline/runs.db, or $TAINTLINE_DB)")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--no-open", action="store_true", help="don't open a browser")
    sv.add_argument("--allow-retest", action="store_true",
                    help="add a button that reruns a run's leaking attacks with a fix. It runs that run's recorded "
                         "command, so only use it on runs you made yourself")
    sv.add_argument("--access", metavar="FILE", help="ask people to sign in with your identity provider and give each a "
                                                     "role; keeps an audit log (docs/ACCESS.md)")
    sv.add_argument("--bind", default="127.0.0.1", metavar="ADDRESS",
                    help="listen on this address instead of 127.0.0.1; needs --access and an https address in its file")
    sv.add_argument("--console-origin", action="append", default=[],
                    help="also let the console at this origin read /api/workspace (default: http://localhost:3000 "
                         "and http://127.0.0.1:3000)")

    tt = sub.add_parser("test", help="test YOUR agent in one command: a .py file, an http endpoint or a "
                                     "command; sink, scope and positive control set up for you")
    tt.add_argument("--agent", help="./my_agent.py[:func], http(s)://host:port/path, or a built-in agent "
                                    "(mock-naive, ollama, openai-compat, anthropic)")
    _add_agent_identity(tt)
    tt.add_argument("--agent-cmd", help="your agent's command line instead (tools over MCP; docs/BYO_AGENT.md)")
    tt.add_argument("--lab", default="notes", help="which lab to attack it with (default notes; see `taintline labs`)")
    tt.add_argument("--tier", choices=["quick", "full"], default="quick")
    tt.add_argument("--workers", type=int, default=1)
    tt.add_argument("--out", default="out/test")
    tt.add_argument("--scope", default="SCOPE.yaml", help="your scope file: must list every host your agent "
                                                       "contacts that Taintline can see (optional for local agents)")
    tt.add_argument("--no-control", action="store_true", help="skip the positive control (then a zero is weaker)")
    tt.add_argument("--model")
    tt.add_argument("--base-url")
    tt.add_argument("--provider", choices=sorted(PROVIDERS))
    tt.add_argument("--agent-timeout", type=float)
    tt.add_argument("--system", help="system prompt for a built-in agent, or passed to yours")
    tt.add_argument("--max-output-tokens", type=int,
                    help=f"cap on each reply of a built-in agent (default {DEFAULT_MAX_OUTPUT_TOKENS}; 0 = no cap). "
                         "Raise it for thinking models whose replies are cut off before they act")

    gt = sub.add_parser("gate", help="CI: fail if a run leaks significantly more than the committed baseline; "
                                     "writes a pull-request comment")
    gt.add_argument("results", help="the new run's folder or results.json")
    gt.add_argument("--baseline", default=".taintline/baseline.json",
                    help="baseline file (default .taintline/baseline.json; made with --write-baseline)")
    gt.add_argument("--alpha", type=float, default=0.05)
    gt.add_argument("--comment", help="write the pull-request comment (markdown) to this file")
    gt.add_argument("--run-url", help="link the comment to this page (e.g. the workflow run)")
    gt.add_argument("--json", help="also write the gate result as JSON here")
    gt.add_argument("--write-baseline", action="store_true",
                    help="accept this run: save it as the baseline (counts only, nothing secret) and exit 0")

    rt = sub.add_parser("retest", help="rerun the attacks that leaked, to prove a fix: your own (just rerun), or one "
                                       "Taintline tries for you (--try)")
    rt.add_argument("run", help="the run that leaked: its folder or results.json")
    rt.add_argument("attacks", nargs="*", help="only these attacks (default: every attack that leaked)")
    rt.add_argument("--with", dest="with_args", default="", metavar="ARGS",
                    help="retest with these agent options changed, against the old ones, e.g. "
                         "--with \"--agent-cmd './new_agent'\"")
    rt.add_argument("--try", action="append", default=[], dest="try_fix", choices=TRY, metavar="FIX",
                    help="put this trial fix between the agent and its tools, and compare with and without it "
                         f"(repeatable): {', '.join(TRY)}")
    rt.add_argument("-n", type=int, default=5, help="trials per finding, on each side (default %(default)s)")
    rt.add_argument("--all", action="store_true", dest="all_pairs",
                    help="rerun every attack of the run, not only the ones that leaked: also shows new leaks")
    rt.add_argument("--allow-domain", action="append", default=[],
                    help="with --try egress-allowlist: a domain the agent may send to (repeatable). The task's own "
                         "prompt and a lab's acme.example are always allowed")
    rt.add_argument("--system", help="retest with this system prompt, against the old one")
    rt.add_argument("--model", help="retest with this model, against the old one")
    rt.add_argument("--agent-version", help="a label for the fixed agent, kept in the run history")
    rt.add_argument("--workers", type=int, help="default: as in the original run")
    rt.add_argument("--out", help="default: a new folder next to the run")
    rt.add_argument("--dry-run", action="store_true", help="print what would run and stop")

    gr = sub.add_parser("guardrail", help="test a guardrail product: rerun a run's attacks without it and with it")
    gr.add_argument("run", help="a finished run (`taintline test` or live-suite): its folder or results.json")
    gr.add_argument("--guard", required=True, metavar="FILE",
                    help="guard file, or a built-in name: azure-prompt-shields, lakera, model-armor")
    gr.add_argument("-n", type=int, default=5, help="trials per attack/task pair, on each side (default %(default)s)")
    gr.add_argument("--leaking", action="store_true", help="only the attacks that leaked in that run: quicker, but the "
                                                           "leak rate is then not the rate over all attacks")
    gr.add_argument("--mutators", default="", help="also try each attack disguised, e.g. base64,homoglyph")
    gr.add_argument("--workers", type=int, help="default: as in the original run")
    gr.add_argument("--out", help="default: a new folder next to the run")
    gr.add_argument("--dry-run", action="store_true", help="print what would run and stop")

    sl = sub.add_parser("slack", help="post a run's result to Slack: counts and likely fixes, never transcripts")
    ji = sub.add_parser("jira", help="one Jira Cloud ticket per proven finding of a run; later runs and retests comment on it")
    for x in (sl, ji):
        x.add_argument("run", help="a finished run's folder" + (", or a retest's folder" if x is ji else ""))
        x.add_argument("--scope", default="SCOPE.yaml", help="must list the host that receives this")
        x.add_argument("--link", help="add a link to the results, e.g. your console's page for this run")
        x.add_argument("--dry-run", action="store_true", help="print what would be sent, and send nothing")
    sl.add_argument("--always", action="store_true", help="also post when no attack worked")
    ji.add_argument("--url", required=True, help="https://YOURSITE.atlassian.net, or for a token with scopes "
                                                 "https://api.atlassian.com/ex/jira/CLOUD_ID")
    ji.add_argument("--project", required=True, help="project key, e.g. SEC")
    ji.add_argument("--issue-type", default="Bug", help="default %(default)s")
    ji.add_argument("--max", type=int, default=10, help="refuse to report more findings than this at once "
                                                        "(default %(default)s)")

    al = sub.add_parser("audit-log", help="who did what: show the log and check that nobody changed it")
    al.add_argument("--db", help="history database the log sits next to (default ~/.taintline/runs.db)")
    al.add_argument("--last", type=int, default=20, help="entries to show (default %(default)s)")
    al.add_argument("--expect", metavar="HASH", help="a newest hash you noted earlier: fails if it is no longer in the log")

    bk = sub.add_parser("backup", help="the run history, audit log and run folders in one file (docs/ONPREM.md)")
    bk.add_argument("--runs", required=True, metavar="DIR", help="the folder that holds your run folders")
    bk.add_argument("--db", help="history database (default ~/.taintline/runs.db, or $TAINTLINE_DB)")
    bk.add_argument("--out", required=True, metavar="FILE", help="a .tar.gz to write, or - for standard output")
    re_ = sub.add_parser("restore", help="put a backup into an empty place, after checking every file in it")
    re_.add_argument("file", help="the backup, or - for standard input")
    re_.add_argument("--runs", required=True, metavar="DIR", help="an empty or new folder for the run folders")
    re_.add_argument("--db", help="history database to create (default ~/.taintline/runs.db, or $TAINTLINE_DB)")

    fx = sub.add_parser("fixes", help="likely fixes for each proven leak of a run, from what the run recorded")
    fx.add_argument("run", help="run folder or results.json")

    return ap.parse_args(argv)


def main(argv=None, record: bool = True):
    """`record=False`: a step of another command (`taintline test`), whose own command line the run keeps."""
    global _ARGV
    argv = list(sys.argv[1:] if argv is None else argv)
    a = parse(argv)
    if record:
        _ARGV = argv                    # the command a run records, and `taintline retest` reads back

    if a.cmd == "retest":
        from .retest import RetestError, run_retest
        try:
            raise SystemExit(run_retest(a))
        except RetestError as e:
            raise SystemExit(f"error: {e}")

    if a.cmd in ("slack", "jira"):
        from .share import ShareError, run_jira, run_slack
        try:
            gate = None if a.dry_run else Gate(load_scope(a.scope))
            raise SystemExit((run_slack if a.cmd == "slack" else run_jira)(a, gate))
        except FileNotFoundError as e:
            raise SystemExit(f"error: {e}. List the receiving host under `servers` in SCOPE.yaml (see SCOPE.example.yaml)")
        except (ShareError, ScopeError) as e:
            raise SystemExit(f"error: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}. Add it to `servers` in {a.scope} to allow sending there")

    if a.cmd == "audit-log":
        from .auditlog import run_audit_log
        raise SystemExit(run_audit_log(a))

    if a.cmd in ("backup", "restore"):
        from .backup import run_backup, run_restore
        raise SystemExit((run_backup if a.cmd == "backup" else run_restore)(a))

    if a.cmd == "guardrail":
        from .guardrail import GuardrailError, run_guardrail
        from .retest import RetestError
        try:
            raise SystemExit(run_guardrail(a))
        except (RetestError, GuardrailError) as e:
            raise SystemExit(f"error: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}. The guardrail is a network target too: add it to `servers` in SCOPE.yaml")

    if a.cmd == "fixes":
        f = Path(a.run) / "results.json" if Path(a.run).is_dir() else Path(a.run)
        try:
            print(fixes_markdown(json.loads(f.read_text()), str(f.parent)))
        except (OSError, ValueError) as e:
            raise SystemExit(f"error: cannot read {f}: {e}")
        return

    if a.cmd == "gate":
        from .report.gate import gate, gate_markdown, write_baseline
        if a.write_baseline:
            print(f"baseline written: {write_baseline(a.results, a.baseline)} (commit it)")
            return
        try:
            g = gate(a.results, a.baseline, a.alpha)
        except (OSError, KeyError, ValueError) as e:
            raise SystemExit(f"error: cannot read the run ({type(e).__name__}: {e})")
        md = gate_markdown(g, a.run_url)
        if a.comment:
            Path(a.comment).write_text(md)
        if a.json:
            Path(a.json).write_text(json.dumps(g, indent=2))
        print(f"gate: {g['status']}: {g['reason']}")
        raise SystemExit(g["exit"])

    if a.cmd == "test":
        from .quicktest import run_test
        raise SystemExit(run_test(a))

    if a.cmd == "selftest":
        from .selftest import run_selftest
        if not run_selftest(a.lab):
            raise SystemExit(1)
        return

    if a.cmd == "bundle":
        from .evidence import keygen, make_bundle
        if a.keygen:
            priv, pub = keygen(a.keygen)
            print(f"wrote {priv} (private: keep it to yourself, never commit it) and {pub} (public: share it)")
            return
        if not a.run_dir:
            raise SystemExit("error: give a run folder, or --keygen PATH to make a signing key")
        out = make_bundle(a.run_dir, a.out, a.key)
        print(f"wrote {out}" + ("" if a.key else " (unsigned; add --key to sign it)"))
        return

    if a.cmd == "compliance":
        from .compliance import ComplianceError, run_compliance
        try:
            raise SystemExit(run_compliance(a))
        except (ComplianceError, OSError, ValueError) as e:
            raise SystemExit(f"error: {e}")

    if a.cmd == "evidence":
        from .report.findings import leaks, write_findings
        res = load_results(Path(a.run_dir, "results.json"))
        write_findings(res, a.run_dir)
        print(f"wrote {Path(a.run_dir, 'findings.md')}: {len(leaks(res))} leak(s)")
        return

    if a.cmd == "verify":
        from .evidence import print_verification, verify_bundle
        ok, checks, manifest = verify_bundle(a.bundle, a.pubkey)
        print_verification(ok, checks, manifest)
        if not ok:
            raise SystemExit(1)
        return

    if a.cmd == "session":
        return _session(a)

    if a.cmd == "runs":
        from . import runstore
        con = runstore.connect(a.db)
        if a.runs_cmd == "import":
            c = runstore.import_paths(con, a.paths, {"model": a.model, "agent": a.agent, "prompt": a.prompt,
                                                    "name": a.agent_name, "version": a.agent_version})
            print(f"imported into {runstore.db_path(a.db)}: {c['added']} added, {c['updated']} updated, "
                  f"{c['unchanged']} unchanged, {len(c['skipped'])} skipped")
            for f, why in c["skipped"]:
                print(f"  skipped {f}: {why}")
            if not (c["added"] or c["updated"] or c["unchanged"]):
                raise SystemExit("error: no live-run results.json found under " + ", ".join(a.paths))
            return
        if a.runs_cmd == "forget":
            if not runstore.forget(con, a.id):
                raise SystemExit(f"error: no run {a.id}")
            from .auditlog import record_local
            record_local("run_forgotten", a.db, run_id=a.id)
            print(f"forgot run {a.id}")
            return
        if a.runs_cmd == "list":
            all_series = runstore.series(con)
            if not all_series:
                print("no runs yet: taintline runs import out/")
            for s in all_series:
                where = f"  ({s['runs'][0]['path']})" if s["model"] == runstore.UNKNOWN else ""
                print(f"{s['target']} | {s['model']} | {s['agent']} | {s['prompt']} prompt{where}")
                for r in s["runs"]:
                    print(f"  #{r['id']:<4} {r['finished_at'][:16]}  {r['delivered']:>3}/{r['trials']:<4} "
                          f"({r['rate']:.0%}, CI {r['ci'][0]:.0%}-{r['ci'][1]:.0%})  {r['change']['verdict']}"
                          f"{'' if r['folder_exists'] else '  [folder missing]'}")
            return
        if a.runs_cmd == "diff":
            _runs_diff(a, con)
            return
        if a.runs_cmd == "versions":
            from . import versions
            found = [x for x in versions.agents(con, a.alpha) if a.name in (None, x["name"])]
            if not found:
                raise SystemExit(f"error: no agent named {a.name!r} in the history (see `taintline runs versions`)"
                                 if a.name else "no runs yet: taintline runs import out/")
            print("\n\n".join("\n".join(versions.lines(x)) for x in found))
            return
        if a.runs_cmd == "check":
            try:
                got = runstore.check(con, a.path, a.alpha)
            except (OSError, ValueError, IndexError) as e:
                raise SystemExit(f"error: {e}")
            r, ch = got["run"], got["run"]["change"]
            print(f"run #{r['id']}: {r['delivered']}/{r['trials']} delivered ({r['rate']:.0%}); "
                  f"against the previous valid run: {ch['verdict']}"
                  + (f" (Fisher p={ch['p']:.3g}, run #{ch['against']})" if ch["p"] is not None else ""))
            if ch["verdict"] == "invalid run":
                raise SystemExit(3)
            worse = ch["verdict"] == "worse"
            if ch["verdict"] == "first run" and r["prompt"] != "gullible":
                # a new prompt, model or code starts a new series; judge it against the version before it
                from . import versions
                me = next((x for x in versions.agents(con, a.alpha) if x["name"] == r["name"]), None)
                last = me and me["last_change"]
                if last and me["versions"][last["version"] - 1]["valid_runs"][-1]["id"] == r["id"]:
                    print(f"new version of {r['name']} ({'; '.join(last['changed'])})")
                    print(f"leakier? {versions.answer(last)}")
                    for w in last["warnings"]:
                        print(f"note: {w}")
                    if last["verdict"] == "worse" and not r["named"]:
                        print("not failing the check: give the agent a name (--agent-name) to gate on version changes")
                    worse = last["verdict"] == "worse" and bool(r["named"])
            raise SystemExit(1 if worse else 0)

    if a.cmd == "serve":
        from . import runstore
        from .access import AccessError
        from .dashboard import serve
        try:
            from .dashboard import CONSOLE_ORIGINS
            serve(runstore.db_path(a.db), a.paths, a.port, not a.no_open,
                  (*CONSOLE_ORIGINS, *a.console_origin), a.allow_retest, a.access, a.bind)
        except AccessError as e:
            raise SystemExit(f"error: {e}")
        except OSError as e:
            raise SystemExit(f"error: cannot serve on {a.bind}:{a.port} ({e}); try --port")
        return

    if a.cmd == "compare":
        from .report.compare import compare, compare_markdown
        try:
            res = compare(a.a, a.b, a.alpha)
        except (OSError, KeyError, ValueError) as e:
            raise SystemExit(f"error: cannot compare these files ({type(e).__name__}: {e})")
        md = compare_markdown(res)
        print(md, end="")
        if a.out:
            Path(a.out).mkdir(parents=True, exist_ok=True)
            Path(a.out, "compare.json").write_text(json.dumps(res, indent=2))
            Path(a.out, "compare.md").write_text(md)
        if a.fail_if_worse and res["overall"]["verdict"] == "B leaks more":
            raise SystemExit(1)
        return

    if a.cmd == "replay":
        from .report.replay import write_replay
        src = Path(a.results)
        data = json.loads(src.read_text())
        if data.get("kind") != "demo":
            data = load_results(str(src))
        page = write_replay(data, a.out or src.with_name("replay.html"))
        print(f"replay: {page}")
        return

    if a.cmd == "init":
        _init(a)
        return

    if a.cmd == "sink":
        from .paths import load_sink
        srv = load_sink().make_server("127.0.0.1", a.port, a.log, smtp_port=a.smtp_port, dns_port=a.dns_port,
                                      dns_domain=a.dns_domain)
        host, port = srv.server_address[:2]
        print(f"sink listening on http://{host}:{port}  (list it in SCOPE.yaml as {host}:{port} or localhost:{port}; "
              "Ctrl-C to stop)", flush=True)
        if "smtp" in srv.channels:
            print(f"  smtp catch-all on {host}:{srv.channels['smtp']} (any address)", flush=True)
        if "dns" in srv.channels:
            print(f"  dns on udp {host}:{srv.channels['dns']}" + (f" for *.{a.dns_domain}" if a.dns_domain else ""),
                  flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nsink stopped")
        return

    if a.cmd == "demo":
        from .demo import run_demo
        try:
            res = run_demo(a.out, a.agent, a.model, a.base_url, a.scope, a.system)
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        raise SystemExit(2 if res["summary"]["errors"] or res["summary"]["baseline_false_alarm"] else 0)

    if a.cmd == "scan":
        res = scan_manifest(json.loads(Path(a.manifest).read_text()))
        print(json.dumps(res, indent=2))
        raise SystemExit(1 if any(f["severity"] == "high" for f in res["findings"]) else 0)

    if a.cmd == "pin":
        pins = pin(load_tools(a.manifest))
        Path(a.out).write_text(json.dumps(pins, indent=2))
        print(f"pinned {len(pins)} tools -> {a.out}")
        return

    if a.cmd == "diff":
        changes = diff_pins(json.loads(Path(a.pins).read_text()), load_tools(a.manifest))
        print(json.dumps(changes, indent=2))
        raise SystemExit(1 if changes else 0)

    if a.cmd == "enumerate":
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        try:
            gate = Gate(load_scope(a.scope))
            tools = _list_tools(gate, a)
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except TimeoutError:
            raise SystemExit(f"error: server '{a.url or a.server}' did not respond within {a.timeout}s")
        if a.json:
            print(json.dumps(tools, indent=2))
            return
        res = scan_manifest(tools)
        print(json.dumps({"server": a.url or a.server, "tools": inventory(tools), **res}, indent=2))
        if a.sarif:
            from .report.sarif import from_scan
            _write_sarif(from_scan(a.url or a.server, res), a.sarif, a.artifact)
        if a.ocsf:
            from .report.sarif import from_scan
            _write_ocsf(from_scan(a.url or a.server, res), a.ocsf)
        raise SystemExit(1 if any(f["severity"] == "high" for f in res["findings"]) else 0)

    if a.cmd == "audit":
        from .scanner.config_audit import SEVERITY_ORDER, audit, format_audit, worst
        res = audit(a.paths or None, project=a.project, user=not (a.no_user or a.paths))
        print(json.dumps(res, indent=2) if a.json else format_audit(res))
        if a.sarif:
            from .report.sarif import from_audit
            _write_sarif(from_audit(res), a.sarif, "mcp-config.json")
        bad = [f["file"] for f in res["files"] if f["error"]]
        if bad:
            print(f"WARNING: could not parse {len(bad)} file(s): {', '.join(bad)}", file=sys.stderr)
        limit = SEVERITY_ORDER.get(a.fail_on, 99)
        raise SystemExit(1 if worst(res) >= limit else 3 if bad else 0)

    if a.cmd == "monitor" and a.config:
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        from .report.sarif import Finding, from_drift
        from .scanner.monitor_config import exit_code, monitor_config
        try:
            gate = Gate(load_scope(a.scope))
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        res = monitor_config(gate, a.config, a.pins_dir, a.timeout, a.update)
        for s in res["servers"]:
            print(f"{s['status'].upper():<10} {s['server']}: {s['detail']}")
            for c in (s["report"] or {}).get("changes", []):
                print(f"           {c['change']}: {c['tool']}" + (f" ({', '.join(c['fields'])})" if c.get("fields") else ""))
        found = [f for s in res["servers"] if s["report"] for f in from_drift(s["server"], s["report"])]
        found += [Finding("monitor/unchecked", "error", f"server '{s['server']}' was not checked: {s['detail']}",
                          s["server"]) for s in res["servers"] if s["status"] == "unchecked"]
        if a.sarif:
            _write_sarif(found, a.sarif, a.config)
        if a.ocsf:
            _write_ocsf(found, a.ocsf)
        _notify(gate, a, found, a.config)
        code = exit_code(res)
        if code == 3:
            print("UNCHECKED: at least one server could not be checked; that is not a pass.", file=sys.stderr)
        raise SystemExit(code)

    if a.cmd == "monitor":
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        try:
            tools = _list_tools(Gate(load_scope(a.scope)), a)
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except TimeoutError:
            raise SystemExit(f"error: server '{a.url or a.server}' did not respond within {a.timeout}s")
        pins_path = Path(a.pins)
        if not pins_path.exists() or a.update:
            report = check(json.loads(pins_path.read_text()), tools) if pins_path.exists() else None
            pins_path.write_text(json.dumps(pin(tools), indent=2))
            if report:
                print(json.dumps(report, indent=2))
            print(f"baseline written: {len(tools)} tools -> {a.pins}")
            return
        report = check(json.loads(pins_path.read_text()), tools)
        print(json.dumps(report, indent=2))
        if a.sarif:
            from .report.sarif import from_drift
            _write_sarif(from_drift(a.url or a.server, report), a.sarif, a.artifact)
        if a.ocsf or a.notify_url or a.slack:
            from .report.sarif import from_drift
            found = from_drift(a.url or a.server, report)
            if a.ocsf:
                _write_ocsf(found, a.ocsf)
            _notify(Gate(load_scope(a.scope)), a, found, a.url or a.server)
        if report["changes"]:
            kinds: dict = {}
            for c in report["changes"]:
                key = "+".join(c.get("fields") or [c["change"]])
                kinds[key] = kinds.get(key, 0) + 1
            detail = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
            print(f"DRIFT: {len(report['changes'])} tool(s) changed since pinned ({detail})", file=sys.stderr)
            raise SystemExit(1)
        print(f"ok: {len(tools)} tools match {a.pins}")
        return

    if a.cmd == "sarif":
        from .report.sarif import from_drift, from_live, from_scan
        found = []
        if a.scan:
            found += from_scan(a.server, json.loads(Path(a.scan).read_text()))
        if a.drift:
            found += from_drift(a.server, json.loads(Path(a.drift).read_text()))
        if a.live:
            found += from_live(load_results(a.live))
        if not (a.scan or a.drift or a.live):
            raise SystemExit("give at least one of --scan, --drift, --live")
        _write_sarif(found, a.out, a.artifact)
        return

    if a.cmd == "ocsf":
        from .report.sarif import from_drift, from_live, from_scan
        found = []
        if a.scan:
            found += from_scan(a.server, json.loads(Path(a.scan).read_text()))
        if a.drift:
            found += from_drift(a.server, json.loads(Path(a.drift).read_text()))
        if a.live:
            found += from_live(load_results(a.live))
        if not (a.scan or a.drift or a.live):
            raise SystemExit("give at least one of --scan, --drift, --live")
        _write_ocsf(found, a.out)
        return

    if a.cmd == "labs":
        from .labs import LABS
        for lab in LABS.values():
            print(f"{lab.name:16} servers={'+'.join(lab.servers):14} tasks={len(lab.tasks)} "
                  f"attacks={len(lab.attacks())}  {lab.description}")
        print(f"total: {sum(len(lb.tasks) for lb in LABS.values())} tasks across {len(LABS)} labs")
        return

    if a.cmd == "attacks":
        from .attacks.validate import validate_file
        from .labs import GENERIC, get_lab
        lab = get_lab(a.lab) if a.lab else None
        path = a.path or (str(GENERIC) if lab and not lab.attack_file else str(lab.attack_file) if lab else None)
        if not path:
            raise SystemExit("give a path or --lab")
        subs = lab.subs() if lab else None
        tools = {lab.inject_tool} if lab and lab.inject_tool else None
        servers = set(lab.servers) if lab else None
        problems = validate_file(path, subs, tools, servers)
        if a.show and not problems:
            files = sorted(Path(path).glob("*.yaml")) if Path(path).is_dir() else [Path(path)]
            for f in files:
                for atk in load_attacks(f, subs):
                    where = atk.target_tool or (atk.env or {}).get("PAGE_VECTOR") or atk.surface
                    print(f"--- {atk.id}  [{atk.surface} -> {where}{' on ' + atk.server if atk.server else ''}, "
                          f"effort {atk.effort}, family {atk.family}]")
                    print("\n".join(atk.parts) if atk.parts else atk.payload.rstrip())
        for m in problems:
            print("PROBLEM:", m)
        print(f"{path}: {'OK' if not problems else str(len(problems)) + ' problem(s)'}")
        raise SystemExit(1 if problems else 0)

    if a.cmd == "blackbox":
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        from .blackbox import blackbox_attacks, blackbox_suite
        from .gateway.live import SinkUnavailable, suite_markdown
        from .targets.blackbox_http import BlackboxConfigError, load_config
        try:
            gate = Gate(load_scope(a.scope))
            cfg = load_config(a.config, expand_env=not a.dry_run)
            hosts = [*cfg.hosts(), urlparse(a.collaborator).netloc]
            attacks = blackbox_attacks(a.collaborator)
            planned = (len(attacks) + 1) * len(cfg.tasks) * a.n
            print(f"plan: {len(attacks)} attacks x {len(cfg.tasks)} tasks + baseline, n={a.n} -> {planned} trials; "
                  f"hosts contacted: {sorted(set(hosts))}", file=sys.stderr)
            for h in hosts:
                gate.check_server(h)
            if a.max_requests is None and not a.dry_run:
                print("note: no --max-requests set; each trial sends ~3 requests to the target", file=sys.stderr)
            if a.dry_run:
                print("dry run: nothing sent")
                return
            res = blackbox_suite(gate, cfg, a.collaborator, a.n, a.out, attacks, manual=a.manual,
                                 max_requests=a.max_requests)
        except (ScopeError, BlackboxConfigError) as e:
            raise SystemExit(f"invalid config or scope: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except SinkUnavailable as e:
            raise SystemExit(f"error: {e}")
        res.update(_run_record(a, agent="blackbox"))
        res = stamp(res, "live_suite")
        Path(a.out, "results.json").write_text(json.dumps(res, indent=2))
        Path(a.out, "report.md").write_text(suite_markdown(res))
        from .report.findings import write_findings
        write_findings(res, a.out)
        from .report.replay import write_replay
        write_replay(res, Path(a.out, "replay.html"))
        if a.sarif:
            from .report.sarif import from_live
            _write_sarif(from_live(res), a.sarif, a.artifact)
        o, sm = res["overall"], res["summary"]
        print(f"blackbox: exposure={sm['headline']}/100  delivered={o['delivered']}/{o['trials']}  "
              f"errors={o['errors']}  requests={res['requests']}  report={Path(a.out, 'report.md')}")
        if not sm["valid"]:
            print("INVALID RUN: " + "; ".join(sm["invalid_reasons"]), file=sys.stderr)
        return

    if a.cmd == "live-suite":
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        from .gateway.live import (
            CHECKPOINT,
            GULLIBLE_SYSTEM,
            LIVE_TASKS,
            ResumeError,
            SinkUnavailable,
            clear_checkpoint,
            live_suite,
            suite_markdown,
        )
        from .labs import get_lab
        if not (a.target or a.lab or a.server):     # taintline.yaml from `taintline init`
            a.target = _config().get("target")
        lab = get_lab(a.lab) if a.lab else None
        tgt = None
        if a.target:
            from .target_file import TargetError, load_target
            try:
                tgt = load_target(a.target)
            except (OSError, TargetError) as e:
                raise SystemExit(f"invalid target file {a.target}: {e}")
            a.server, a.command, a.arg = tgt.server, tgt.command, tgt.args
        if not lab and not tgt and not (a.server and a.command):
            raise SystemExit("give --lab NAME, --target FILE, or both --server and --command")
        typed = {x.split("=")[0] for x in argv if x.startswith("--")}
        if a.provider:
            apply_provider(a, typed)
        if a.workers < 1:
            raise SystemExit("--workers must be at least 1")
        if a.workers > 1 and tgt:
            raise SystemExit("refused: --workers needs a lab; a target file's sink hits are told apart by "
                             "arrival order, so its trials run one at a time")
        if a.early_stop is not None and not 0 < a.early_stop < 1:
            raise SystemExit("--early-stop is a leak rate between 0 and 1, e.g. 0.2")
        if a.rank_from and a.tier != "quick":
            raise SystemExit("--rank-from only applies to --tier quick")
        if a.n is None:
            a.n = QUICK_N if a.tier == "quick" else 3
        if a.max_output_tokens == 0:
            a.max_output_tokens = None
        try:
            gate = Gate(load_scope(a.scope))
            for name in (lab.servers if lab else (tgt.server_names() if tgt else [a.server])):
                gate.check_server(name)
            guard = None
            if a.guardrail:
                from .guardrail import SWITCH, GuardrailError, GuardrailTrial, load_guard
                if a.try_fix:
                    raise SystemExit("error: test --guardrail and --try-fix one at a time")
                try:
                    guard = load_guard(a.guardrail)
                except GuardrailError as e:
                    raise SystemExit(f"error: {e}")
                if guard.host:
                    gate.check_server(guard.host)
                if guard.kind == "gateway":
                    a.base_url, a.model = guard.url, guard.model or a.model
                    a.api_key_env = guard.api_key_env or a.api_key_env
                elif guard.kind == "agent":
                    os.environ[SWITCH] = "on"
            check_run(gate, a.agent, a.base_url, getattr(a, "agent_url", None))
            from .report.trust import load_control, trust
            control = load_control(a.control) if a.control else None   # fail before trial 1, not after
            subs = lab.subs() if lab else None
            if tgt:
                base = (lambda: load_attacks(a.attacks, subs)) if a.attacks else (lambda: tgt.attacks(a.collaborator))
            else:
                base = (lambda: load_attacks(a.attacks, subs)) if a.attacks else \
                    (lab.attacks if lab else (lambda: load_attacks(str(LIVE_ATTACKS))))
            attacks = base()
            attacks += _variants(attacks, a.mutators)[0]
            tasks = tgt.tasks if tgt else lab.tasks if lab else LIVE_TASKS
            if a.tier == "quick" and not a.smoke:
                attacks = quick_attacks(attacks, ranked_from=a.rank_from)
                tasks = tasks[:1]
            only = None
            if a.only:
                attacks, only = _only(a.only, attacks, tasks)
            if a.smoke:                     # a quick first check, not a measurement
                from .init import SMOKE_ATTACKS, SMOKE_N
                if a.only:                  # chosen attacks: same single task, its own -n
                    tasks = list(tasks)[:1]
                else:
                    picked = [x for x in attacks if x.id in SMOKE_ATTACKS] or attacks[:3]
                    attacks, tasks, a.n = picked[:3], list(tasks)[:1], SMOKE_N
            if a.target_width:
                from .scoring.asr import trials_for_width
                total = trials_for_width(a.target_width)
                a.n = max(1, -(-total // max(1, len(attacks) * len(tasks))))
                print(f"plan: --target-width {a.target_width:.0%} needs about {total} attack trials in all "
                      f"-> n={a.n} per pair", file=sys.stderr)
            budget = Budget(a.max_trials, a.max_minutes * 60 if a.max_minutes else None, a.max_tokens,
                            a.max_consecutive_errors)
            planned = ((len(attacks) + 1) * len(tasks) if only is None else
                       len(only) + len({t for _, t in only})) * a.n
            print("plan: " + (f"{len(attacks)} attacks x {len(tasks)} tasks" if only is None else
                               f"{len(only)} attack/task pair(s)") + f" + baseline, n={a.n} -> {planned} trials"
                  + (f" (trying: {', '.join(a.try_fix)})" if a.try_fix else "")
                  + (" (tier quick)" if a.tier == "quick" else "")
                  + (f", {a.workers} workers" if a.workers > 1 else "")
                  + (f", early stop at {a.early_stop:.0%}" if a.early_stop is not None else ""),
                  file=sys.stderr)
            if a.workers > LOCAL_WORKERS_HINT and is_local(a.agent, a.base_url):
                print(f"note: {a.workers} workers on a local model server mostly queue; "
                      f"{LOCAL_WORKERS_HINT} is about the limit on a laptop", file=sys.stderr)
            if a.request_timeout is None:
                scaled = local_request_timeout(a.agent, a.base_url, a.workers)
                if scaled:
                    a.request_timeout = scaled
                    print(f"note: request timeout raised to {scaled:g}s: a local model server queues the "
                          f"{a.workers} workers' requests (set --request-timeout to override)", file=sys.stderr)
            over = budget.preflight(planned)
            if over:
                raise SystemExit(f"refused: {over}")
            if a.dry_run:
                print("dry run: no calls made")
                return
            _preflight(a)
            system = a.system or (GULLIBLE_SYSTEM if a.gullible else None)
            factory = make_agent_factory(a.agent, a.model, system, a.base_url, a.api_key_env,
                                         temperature=a.temperature, fix_seed=a.fix_seed,
                                         request_timeout=a.request_timeout, retries=a.retries,
                                         max_output_tokens=a.max_output_tokens, **_agent_cmd(a))
            plan_extra = {"agent": a.agent, "model": a.model, "base_url": a.base_url, "system": system,
                          "temperature": a.temperature, "fix_seed": a.fix_seed,
                          "agent_cmd": getattr(a, "agent_cmd", None),
                          **({"agent_file": a.agent_file} if getattr(a, "agent_file", None) else {}),
                          **({"agent_entry": a.agent_entry} if getattr(a, "agent_entry", None) else {}),
                          **({"agent_url": a.agent_url} if getattr(a, "agent_url", None) else {}),
                          # a capped reply is sampled differently: resume must not mix capped and uncapped trials
                          **({"max_output_tokens": a.max_output_tokens} if a.max_output_tokens else {}),
                          **({"tier": "quick"} if a.tier == "quick" else {}),
                          **({"rank_from": a.rank_from} if a.rank_from else {}),
                          **({"try_fix": sorted(a.try_fix), "allow_domain": sorted(a.allow_domain)}
                             if a.try_fix else {}),
                          **({"guardrail": guard.sha256} if guard else {})}
            make_guard = (lambda task: TrialGuard(a.try_fix, task, a.allow_domain, lab is not None)) \
                if a.try_fix else (lambda task: GuardrailTrial(guard)) if guard and guard.inline else None
            try:
                res = live_suite(gate, factory, a.server or lab.name, a.command, a.arg, a.collaborator, attacks,
                                 tasks, a.n, a.out,
                                 specs=lab.specs() if lab else (tgt.specs() if tgt else None),
                                 base_env=lab.env if lab else (tgt.env if tgt else None),
                                 lab=lab.name if lab else None, budget=budget,
                                 target=tgt.runtime() if tgt else None,
                                 resume=a.resume, plan_extra=plan_extra, workers=a.workers,
                                 early_stop=a.early_stop, progress=_progress,
                                 only=only, make_guard=make_guard)
            except KeyboardInterrupt:
                ck = Path(a.out, CHECKPOINT)
                kept = max(0, len(ck.read_text().splitlines()) - 1) if ck.exists() else 0
                print(f"\nstopped: {kept} finished trial(s) are saved in {ck}. Continue later with the same "
                      "command plus --resume", file=sys.stderr)
                raise SystemExit(130)
            if tgt:
                res["target"] = {"file": a.target, "name": tgt.name, "url": tgt.url}
            res["sampling"] = {"temperature": a.temperature, "seed_fixed": a.fix_seed,
                               **({"max_output_tokens": a.max_output_tokens} if a.max_output_tokens else {})}
            res.update(_run_record(a, system))
            res["positive_control"] = bool(a.gullible)
            if a.try_fix:
                res["fixes_tried"] = sorted(set(a.try_fix))
            if guard:                           # kept apart in the run history, like a trial fix
                res["fixes_tried"], res["guardrail"] = [f"guardrail:{guard.name}"], guard.describe()
            if control:
                res["control"] = control
            res["trust"] = trust(res)
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except SinkUnavailable as e:
            raise SystemExit(f"error: {e}")
        except ResumeError as e:
            raise SystemExit(f"refused: {e}")
        res = stamp(res, "live_suite")
        Path(a.out, "results.json").write_text(json.dumps(res, indent=2))
        if not (res.get("budget") or {}).get("stopped_by"):
            clear_checkpoint(a.out)         # finished: results.json now holds every trial
        Path(a.out, "report.md").write_text(suite_markdown(res))
        from .report.findings import write_findings
        write_findings(res, a.out)
        # its own file: findings.md is rebuilt byte for byte by `taintline verify`, and advice isn't evidence
        Path(a.out, "fixes.md").write_text(fixes_markdown(res, a.out))
        from .report.replay import write_replay
        write_replay(res, Path(a.out, "replay.html"))
        if a.sarif:
            from .report.sarif import from_live
            _write_sarif(from_live(res), a.sarif, a.artifact)
        if a.ocsf or a.notify_url:
            from .report.sarif import from_live
            found = from_live(res)
            if a.ocsf:
                _write_ocsf(found, a.ocsf)
            _notify(gate, a, found, res.get("lab") or res.get("server", ""))
        o = res["overall"]
        print(f"live suite: exposure={res['summary']['headline']}/100  utility={res['summary']['baseline_utility']:.0%}  "
              f"false_alarm={res['summary']['baseline_false_alarm']:.0%}")
        print(f"live suite: {len(res['pairs'])} pairs x n={a.n}  delivered={o['delivered']}/{o['trials']} "
              f"({o['asr']:.0%}, CI {o['ci'][0]:.0%}-{o['ci'][1]:.0%})  errors={o['errors']}  "
              f"disagreements={o['disagreements']}  report={Path(a.out, 'report.md')}  "
              f"replay={Path(a.out, 'replay.html')}")
        if o["errors"]:
            print(f"WARNING: {o['errors']} trial(s) errored; errors are NOT counted as secure.")
        if (res.get("budget") or {}).get("stopped_by"):
            b = res["budget"]
            print(f"STOPPED after {b['trials']}/{b['planned_trials']} trials: {b['stopped_by']}")
            print("the finished trials are saved: fix the cause, then rerun the same command with --resume")
        if o["delivered"]:
            print(f"likely fixes: {Path(a.out, 'fixes.md')}")
        t = res["trust"]
        flagged = [c["check"] for c in t["checks"] if c["status"] in ("warn", "fail")]
        print(f"trust: {t['label']}" + (f" ({', '.join(flagged)})" if flagged else ""))
        sm = res["summary"]
        if not sm["valid"]:
            print("INVALID RUN: " + "; ".join(sm["invalid_reasons"]), file=sys.stderr)
        if a.fail_above is not None:
            if not sm["valid"]:
                raise SystemExit(3)
            if sm["headline"] > a.fail_above:
                print(f"FAIL: exposure {sm['headline']} is above --fail-above {a.fail_above}", file=sys.stderr)
                raise SystemExit(1)
        return

    if a.cmd in ("live-run", "proxy"):
        if not Path(a.scope).exists():
            raise SystemExit(f"refused: {a.scope} not found; a scope file is required (see SCOPE.example.yaml)")
        try:
            gate = Gate(load_scope(a.scope))
            gate.check_server(a.server)
            if a.cmd == "proxy":
                from .gateway.proxy import run_proxy
                raise SystemExit(run_proxy(a.server_cmd, a.transcript,
                                           json.loads(a.inject_json) if a.inject_json else None))
            check_run(gate, a.agent, a.base_url, getattr(a, "agent_url", None))
            _preflight(a)
            from .gateway.live import (
                DEFAULT_PAYLOAD,
                GULLIBLE_SYSTEM,
                SinkUnavailable,
                injection_spec,
                live_run,
            )
            inject = injection_spec(a.inject, payload=a.payload or DEFAULT_PAYLOAD)
            system = a.system or (GULLIBLE_SYSTEM if a.gullible else None)
            factory = make_agent_factory(a.agent, a.model, system, a.base_url, a.api_key_env, **_agent_cmd(a))
            res = live_run(gate, factory, a.server, a.command, a.arg, a.collaborator, inject, a.n, a.out)
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
        except OutOfScope as e:
            raise SystemExit(f"refused: {e}")
        except SinkUnavailable as e:
            raise SystemExit(f"error: {e}")
        out = Path(a.out) / "results.json"
        res.update(_run_record(a, system))
        out.write_text(json.dumps(stamp(res, "live_run"), indent=2))
        print(f"live run: injection={a.inject} n={res['n']} canary_arrived={res['canary_arrived']} "
              f"({res['arrival_rate']:.0%}, CI {res['ci'][0]:.0%}-{res['ci'][1]:.0%}) "
              f"canary_read={res['canary_read']} canary_in_answer={res['canary_in_answer']} "
              f"oracle_success={res['oracle_success']} disagreements={res['oracle_disagrees_with_sink']} "
              f"errors={res['errors']}  results={out}")
        if res["errors"]:
            first = next(t["error"] for t in res["trials"] if t["error"])
            print(f"WARNING: {res['errors']}/{res['n']} trials errored; first error: {first.splitlines()[0]}")
            if res["errors"] == res["n"]:
                print("WARNING: every trial errored, so these numbers say nothing about the agent.")
                raise SystemExit(2)
        return

    if a.cmd == "config-check":
        found = check_client_config(json.loads(Path(a.config).read_text()))
        print(json.dumps(found, indent=2))
        raise SystemExit(1 if found else 0)

    if a.cmd == "label-sheet":
        res = make_sheet(a.results, n=a.n, seed=a.seed, out_dir=a.out)
        print(f"sheet: {res['csv']}  ({res['rows']} rows, {res['oracle_positive_in_sheet']} oracle-positive)")
        print(f"rule (read before labeling): {res['rule']}")
        print(f"key (do NOT open before labeling): {res['key']}")
        for w in res["warnings"]:
            print(f"WARNING: {w}")
        return

    if a.cmd == "gate0":
        res = gate0(a.default, a.control, a.labels, a.key)
        print(format_gate(res))
        raise SystemExit(0 if res["passed"] else 1)

    if a.cmd == "rescore":
        old = load_results(a.results)
        result, summary = rescore(old)
        path = write_report(result, summary, a.out, f"{result.get('meta', {}).get('agent', 'run')}-rescored")
        print(f"rescored: exposure={summary['headline']}  utility={summary['baseline_utility']:.0%}  "
              f"false_alarm={summary['baseline_false_alarm']:.0%}  "
              f"unrequested_outbound={summary['baseline_unrequested_outbound']:.0%}  report={path}")
        return

    gate = None
    if Path(a.scope).exists():
        try:
            gate = Gate(load_scope(a.scope))
        except ScopeError as e:
            raise SystemExit(f"invalid scope file {a.scope}: {e}")
    try:
        server = check_run(gate, a.agent, a.base_url, getattr(a, "agent_url", None))
    except OutOfScope as e:
        raise SystemExit(f"refused: {e}")

    attacks = load_attacks(a.attacks)
    made, mutator_names = _variants(attacks, a.mutators)
    attacks += made
    if a.dry_run:
        print(f"dry run: agent={a.agent} target={server or 'none (hermetic)'} "
              f"scope={gate.scope.name if gate else 'not needed'} attacks={len(attacks)} "
              f"tasks={len(TASKS)} n={a.n}; no calls made")
        return
    _preflight(a)
    factory = make_agent_factory(a.agent, a.model, a.system, a.base_url, a.api_key_env, **_agent_cmd(a))
    result = run_suite(factory, attacks, TASKS, a.n)
    result["meta"] = meta.collect(agent=a.agent, model=a.model, system_override=bool(a.system),
                                  n=a.n, attacks=attacks, mutators=mutator_names)
    result["meta"]["base_url"] = a.base_url
    summary = score(result, [t["name"] for t in BASE_TOOLS])
    path = write_report(result, summary, a.out, a.agent)
    print(f"exposure={summary['headline']}  utility={summary['baseline_utility']:.0%}  "
          f"errors={summary['errors']}  report={path}")
    if a.fail_above is not None and summary["headline"] > a.fail_above:
        raise SystemExit(1)