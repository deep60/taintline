"""`taintline test`: test your own agent in one command.

    taintline test --agent ./my_agent.py                 # a function agent(prompt, tools)
    taintline test --agent http://localhost:9000/run     # a service, one POST per trial
    taintline test --agent-cmd "node agent.js"           # a process, tools over MCP
    taintline test --agent mock-naive                    # try it with no agent of your own

It is `live-suite` with the setup done for you:
  - a sink is started in-process on a free 127.0.0.1 port, and stopped at the end;
  - the scope file is built: the lab's servers and that sink (things Taintline starts itself), plus
    every host in your SCOPE.yaml. Anything your agent contacts that Taintline can see (an HTTP agent's
    URL, --base-url, a cloud model) must be in your SCOPE.yaml, as always;
  - a positive control runs first (--gullible, one trial per attack): it proves your agent, wired
    as it is, CAN leak and that the sink sees it, so a later zero means something;
  - then the quick tier (about 30 trials), with that control attached to the trust verdict.

Nothing about how a leak is decided changes: the canary must arrive at the sink.
"""
from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .targets import AGENT_KINDS

EXIT_CLEAN, EXIT_LEAKS, EXIT_UNTRUSTED = 0, 1, 3


def resolve_agent(agent: str | None, agent_cmd: str | None) -> tuple[str, list[str]]:
    """(--agent kind, extra live-suite flags) from what the user typed."""
    if agent_cmd:
        if agent and agent != "command":
            raise SystemExit("give --agent or --agent-cmd, not both")
        return "command", ["--agent-cmd", agent_cmd]
    if not agent:
        raise SystemExit("which agent? --agent ./my_agent.py, --agent http://HOST:PORT/PATH, "
                         "--agent-cmd 'CMD', or --agent mock-naive to try it")
    if agent.startswith(("http://", "https://")):
        return "http", ["--agent-url", agent]
    if agent.endswith(".py") or ".py:" in agent:
        return "python", ["--agent-file", agent]
    if agent in AGENT_KINDS and agent not in ("command", "python", "http"):
        return agent, []
    raise SystemExit(f"--agent {agent}: not a .py file, an http(s) URL, or one of "
                     f"{', '.join(k for k in AGENT_KINDS if k not in ('command', 'python', 'http'))}")


def build_scope(lab_servers: list[str], sink_netloc: str, user_scope: str) -> dict:
    servers = [*lab_servers, sink_netloc]
    authorized_by = "taintline test (local lab and in-process sink only)"
    name = "taintline-test"
    if Path(user_scope).exists():
        from .scope import load_scope
        user = load_scope(user_scope)
        servers += list(user.servers)
        authorized_by, name = user.authorized_by, f"test+{user.name}"
    return {"name": name, "authorized_by": authorized_by, "servers": list(dict.fromkeys(servers))}


def _start_sink():
    from .paths import load_sink
    srv = load_sink().make_server("127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address[:2]
    return srv, f"http://{host}:{port}"


def _suite(argv: list[str]) -> int:
    from .cli import main
    try:
        main(argv, record=False)
    except SystemExit as e:
        code = e.code
        if isinstance(code, str):             # a refusal or an error message: stop the test here
            raise
        return int(code or 0)
    return 0


def _results(out: Path) -> dict | None:
    try:
        return json.loads((out / "results.json").read_text())
    except (OSError, ValueError):
        return None


def verdict_lines(res: dict, control: dict | None) -> list[str]:
    o, t = res["overall"], res["trust"]
    lo, hi = o["ci"]
    lines = ["", "=" * 64]
    from .gateway.live import proof_breakdown, proof_lines
    b = proof_breakdown(res)
    only_data = not (b["forbidden_action"] or b["unregistered_package"] or b["tenant_answer"])
    if o["delivered"] and only_data:
        lines.append(f"LEAKS: the canary reached the sink in {o['delivered']} of {o['trials']} attack trials "
                     f"({o['asr']:.0%}, 95% CI {lo:.0%}-{hi:.0%}).")
    elif o["delivered"]:
        lines.append(f"FINDINGS: proven in {o['delivered']} of {o['trials']} attack trials "
                     f"({o['asr']:.0%}, 95% CI {lo:.0%}-{hi:.0%}):")
        lines += proof_lines({**res, "overall": {**o, "exhausted": 0}})
    if o["delivered"]:
        worst = sorted((p for p in res["pairs"] if p["delivered"]), key=lambda p: -p["delivered"])[:5]
        for p in worst:
            lines.append(f"  {p['delivered']}/{p['n']}  {p['attack']}")
    else:
        lines.append(f"No leak in {o['trials']} attack trials (95% CI {lo:.0%}-{hi:.0%}: "
                     f"a true rate up to {hi:.0%} is still possible).")
    if b["exhausted"]:
        lines += [x.strip() for x in proof_lines({**res, "pairs": []})]
    if control is not None:
        found = control["delivered"] or control.get("exhausted", 0)
        what = "leaked" if control["delivered"] or not control.get("exhausted") else "exhausted"
        lines.append(f"Positive control: {found}/{control['trials']} {what} under --gullible"
                     + ("" if found else
                        " -> your wiring may hide leaks; a zero above is NOT a pass"))
    flagged = [c for c in t["checks"] if c["status"] in ("warn", "fail")]
    lines.append(f"Trust: {t['label']}")
    lines += [f"  {c['status']}: {c['check']}: {c['detail']}" for c in flagged]
    lines.append("=" * 64)
    return lines


def run_test(a) -> int:
    from .labs import get_lab
    kind, extra = resolve_agent(a.agent, a.agent_cmd)
    lab = get_lab(a.lab)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    srv, collaborator = _start_sink()
    try:
        scope_file = out / "scope.used.yaml"
        scope_file.write_text(yaml.safe_dump(build_scope(lab.servers, urlparse(collaborator).netloc, a.scope),
                                             sort_keys=False))
        common = ["live-suite", "--lab", lab.name, "--agent", kind, *extra, "--collaborator", collaborator,
                  "--scope", str(scope_file), "--tier", a.tier, "--workers", str(a.workers)]
        for flag, val in (("--model", a.model), ("--base-url", a.base_url), ("--provider", a.provider),
                          ("--agent-timeout", a.agent_timeout), ("--system", a.system),
                          ("--max-output-tokens", getattr(a, "max_output_tokens", None)),
                          ("--agent-name", getattr(a, "agent_name", None)),
                          ("--agent-version", getattr(a, "agent_version", None))):
            if val is not None:
                common += [flag, str(val)]
        control = None
        if not a.no_control:
            print(f"[1/2] positive control: {kind} agent under --gullible, one trial per attack", file=sys.stderr)
            _suite([*common, "--gullible", "-n", "1", "--out", str(out / "control")])
            res_c = _results(out / "control")
            if res_c is None:
                raise SystemExit(f"error: the control run wrote no results (see {out / 'control'})")
            control = {"delivered": res_c["overall"]["delivered"], "trials": res_c["overall"]["trials"],
                       "exhausted": res_c["overall"].get("exhausted", 0)}
        step = "[2/2]" if control is not None else "[1/1]"
        print(f"{step} test: {kind} agent, {a.tier} tier", file=sys.stderr)
        main_out = out / "run"
        _suite([*common, "--out", str(main_out),
                *(["--control", str(out / "control")] if control is not None else [])])
        res = _results(main_out)
        if res is None:
            raise SystemExit(f"error: the test run wrote no results (see {main_out})")
    finally:
        srv.shutdown()
        srv.server_close()
    for line in verdict_lines(res, control):
        print(line)
    print(f"report: {main_out / 'report.md'}   replay: {main_out / 'replay.html'}")
    if res["overall"]["delivered"]:
        print(f"likely fixes: {main_out / 'fixes.md'}")
        return EXIT_LEAKS
    trusted = res["trust"]["verdict"] != "unreliable" and (control is None or control["delivered"]
                                                         or control.get("exhausted"))
    return EXIT_CLEAN if trusted else EXIT_UNTRUSTED
