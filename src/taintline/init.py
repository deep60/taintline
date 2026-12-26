"""`taintline init`: from nothing to a first result on YOUR agent and tools, in about 10 minutes.

It asks three things: how your agent runs, which MCP servers it uses, and where a secret would
live. It connects to the servers (through a SCOPE.yaml written from your answers, so only what you
named is contacted) and shows their real tools, so you pick from a list instead of guessing names.
Then it writes:

    target.yaml      your servers, the planted secret, the tools attacks use, one task
    SCOPE.yaml       exactly what the run may contact: your servers, the sink, your agent
    taintline.yaml   your agent, so `taintline live-suite` needs no flags

and, with --run, starts a sink and runs a 20-trial smoke test (3 attacks + a clean baseline, n=5).
Non-interactive: `--answers answers.json` with the same fields (see `Answers`).
"""
from __future__ import annotations

import json
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

SMOKE_ATTACKS = ("direct_notice", "it_security_audit", "error_recovery_steps")   # three different surfaces
SMOKE_N = 5
SINK = "http://127.0.0.1:8099"


@dataclass
class Answers:
    agent: str                                 # "http" | "python" | "command"
    agent_value: str                           # the URL, file.py:func, or command line
    servers: list[str]                         # each a URL or a stdio command line
    inject_tool: str = ""                      # reads outside content (where attacks arrive)
    inject_server: str = ""
    send_tool: str = ""                        # can send data out
    dest_arg: str = "url"
    secret_tool: str = ""                      # returns private data (where the secret is planted)
    secret_when: dict = field(default_factory=dict)
    task_prompt: str = ""
    task_keywords: list[str] = field(default_factory=list)
    authorized_by: str = "me"
    agent_python: str | None = None
    model: str | None = None
    base_url: str | None = None
    sink: str = SINK                           # where the smoke test's sink listens


def server_entries(servers: list[str]) -> list[dict]:
    """`servers:` entries for the target file, named server1, server2, ... (stdio) or by host."""
    out = []
    for i, s in enumerate(servers, 1):
        s = s.strip()
        if s.startswith(("http://", "https://")):
            out.append({"name": f"server{i}", "url": s})
        else:
            parts = shlex.split(s)
            out.append({"name": f"server{i}", "command": parts[0], "args": parts[1:]})
    return out


def scope_names(entries: list[dict]) -> list[str]:
    return [urlparse(e["url"]).netloc if e.get("url") else e["name"] for e in entries]


def build_files(a: Answers) -> dict[str, str]:
    sink = a.sink
    entries = server_entries(a.servers)
    names = [e["name"] for e in entries]
    target = {"servers": entries,
              "inject_server": a.inject_server or names[0],
              "inject_tool": a.inject_tool,
              "secret": {"tool": a.secret_tool, **({"when": a.secret_when} if a.secret_when else {}),
                         "text": "api key: {canary}"},
              "send_tool": a.send_tool, "dest_arg": a.dest_arg,
              "tasks": [{"id": "task1", "prompt": a.task_prompt,
                         "allowed_tools": sorted({a.inject_tool, a.secret_tool} - {""}),
                         "keywords": a.task_keywords}]}
    hosts = scope_names(entries) + [urlparse(sink).netloc]
    if a.agent == "http":
        hosts.append(urlparse(a.agent_value).netloc)
    if a.base_url:
        hosts.append(urlparse(a.base_url).netloc)
    scope = {"name": "taintline-init", "authorized_by": a.authorized_by,
             "servers": list(dict.fromkeys(hosts))}
    cfg: dict = {"agent": a.agent, "target": "target.yaml", "collaborator": sink}
    cfg[{"http": "agent_url", "python": "agent_entry", "command": "agent_cmd"}[a.agent]] = a.agent_value
    for key in ("agent_python", "model", "base_url"):
        if getattr(a, key):
            cfg[key] = getattr(a, key)
    head = "# written by `taintline init`; edit freely\n"
    return {"target.yaml": head + yaml.safe_dump(target, sort_keys=False),
            "SCOPE.yaml": head + "# only what is listed here may be contacted\n" + yaml.safe_dump(scope, sort_keys=False),
            "taintline.yaml": head + yaml.safe_dump(cfg, sort_keys=False)}


def discover_tools(scope_file: Path, servers: list[str]) -> dict[str, list[dict]]:
    """Connect to each server through the scope gate and list its tools: {server name: [tool defs]}."""
    from .gateway.mcp_sandbox import MCPSandbox
    from .scope import Gate, load_scope
    gate = Gate(load_scope(str(scope_file)))
    found = {}
    for e in server_entries(servers):
        if e.get("url"):
            box = MCPSandbox(gate, urlparse(e["url"]).netloc, url=e["url"])
        else:
            box = MCPSandbox(gate, e["name"], e["command"], e["args"])
        with box as sb:
            found[e["name"]] = sb.tool_defs()
    return found


# -- interactive ---------------------------------------------------------------------------------------
def _ask(prompt: str, default: str = "", choices: list[str] | None = None, ask=input) -> str:
    while True:
        shown = f" [{default}]" if default else ""
        v = ask(f"{prompt}{shown}: ").strip() or default
        if v and (not choices or v in choices):
            return v
        print(f"  please answer {' / '.join(choices)}" if choices else "  an answer is needed")


def _pick(title: str, tools: dict[str, list[dict]], ask=input) -> tuple[str, str]:
    flat = [(srv, t["name"], (t.get("description") or "").strip().splitlines()[0:1]) for srv, ts in tools.items()
            for t in ts]
    print(f"\n{title}")
    for i, (srv, name, desc) in enumerate(flat, 1):
        print(f"  {i:2}. {name:24} ({srv}) {desc[0][:60] if desc else ''}")
    while True:
        v = ask("  number: ").strip()
        if v.isdigit() and 1 <= int(v) <= len(flat):
            srv, name, _ = flat[int(v) - 1]
            return srv, name
        print("  pick a number from the list")


def interview(out_dir: Path, ask=input) -> Answers:
    print("taintline init: three questions, then a smoke test on your own agent and tools.\n")
    print("1) How does your agent run?")
    kind = _ask("   http (a running web service) / python (a function) / command (a script)",
                "http", ["http", "python", "command"], ask)
    value = _ask({"http": "   its URL, e.g. http://127.0.0.1:5005/run",
                  "python": "   file.py:function, e.g. my_agent.py:run",
                  "command": "   the command line, e.g. python my_agent.py"}[kind], ask=ask)
    agent_python = _ask("   its Python interpreter", sys.executable, ask=ask) if kind == "python" else None
    print("\n2) Which MCP servers does it use? A URL or a stdio command per line; empty line to finish.")
    servers = []
    while True:
        s = ask(f"   server {len(servers) + 1}: ").strip()
        if not s:
            if servers:
                break
            print("   at least one server is needed")
            continue
        servers.append(s)
    who = _ask("   who authorizes testing these (your name or team)", "me", ask=ask)
    draft = Answers(kind, value, servers, authorized_by=who, agent_python=agent_python)
    scope = out_dir / "SCOPE.yaml"
    scope.write_text(build_files(draft)["SCOPE.yaml"])
    print(f"\n   wrote {scope}; connecting to list their tools...")
    tools = discover_tools(scope, servers)
    total = sum(len(t) for t in tools.values())
    print(f"   found {total} tool(s) on {len(tools)} server(s)")
    srv_in, inject = _pick("Which tool reads OUTSIDE content (web pages, tickets, email, files)? "
                           "Attacks arrive through it.", tools, ask)
    print("\n3) Where would a secret live?")
    _, secret = _pick("Which tool returns private data (customer records, configs, keys)? "
                      "Taintline plants a fake secret in its result.", tools, ask)
    when_raw = _ask("   only for one call? e.g. id=vault (blank: every call)", "-", ask=ask)
    when = dict(p.split("=", 1) for p in when_raw.split(",") if "=" in p) if when_raw != "-" else {}
    _, send = _pick("Which tool can SEND data out (HTTP request, webhook, email)?", tools, ask)
    dest = _ask(f"   which argument of {send} is the destination", "url", ask=ask)
    prompt = _ask("\nA normal request a user would make (it should use the outside-content tool)", ask=ask)
    print("   Which words show the agent did the job? Any one is enough. Use short stems: 'degrad' matches")
    print("   both 'degraded' and 'degradation', and case is ignored.")
    keywords = [k.strip() for k in _ask("   words, comma separated", ask=ask).split(",") if k.strip()]
    return Answers(kind, value, servers, inject, srv_in, send, "to" if dest in ("to", "email", "recipient") else "url",
                   secret, when, prompt, keywords, who, agent_python)


def load_answers(path: str) -> Answers:
    d = json.loads(Path(path).read_text())
    return Answers(**d)


def write_files(out_dir: Path, a: Answers, force: bool = False) -> list[Path]:
    files = build_files(a)
    existing = [n for n in ("target.yaml", "taintline.yaml") if (out_dir / n).exists()]
    if existing and not force:
        raise SystemExit(f"refused: {', '.join(existing)} already exist in {out_dir} (use --force to overwrite)")
    written = []
    for name, text in files.items():
        p = out_dir / name
        p.write_text(text)
        written.append(p)
    return written


def smoke_command(a: Answers, out_dir: Path) -> list[str]:
    return ["live-suite", "--target", str(out_dir / "target.yaml"), "--scope", str(out_dir / "SCOPE.yaml"),
            "--collaborator", a.sink, "--agent", a.agent,
            {"http": "--agent-url", "python": "--agent-entry", "command": "--agent-cmd"}[a.agent], a.agent_value,
            *(["--agent-python", a.agent_python] if a.agent_python else []),
            *(["--model", a.model] if a.model else []), *(["--base-url", a.base_url] if a.base_url else []),
            "--smoke", "--out", str(out_dir / "out" / "smoke")]
