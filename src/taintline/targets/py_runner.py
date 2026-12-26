"""Run a Python agent FUNCTION as a Taintline command agent. Standard library only, and it never
imports taintline: it runs under the agent's own interpreter (`--agent-python`), so the agent's
framework can pin whatever versions it needs (LangGraph's MCP adapters need MCP SDK 1.x, for one).

    python py_runner.py my_agent.py:run          a file, relative to the working directory
    python py_runner.py mypkg.agents:run         or an importable module

The function is called with the keyword arguments it accepts, from:

    prompt, mcp_url, system, model, base_url, seed

It may be sync or async. It returns the answer as a str, or a dict
{"answer": str, "tokens": int, "turn_limit": bool}. An exception is an error (its last line is
reported). The rest of the contract is the command agent's (command_agent.py).
"""
from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import sys
from pathlib import Path

EXIT_TURN_LIMIT = 4
USAGE = "usage: py_runner.py path/to/agent.py:function  (or module.name:function)"


def load(entry: str):
    target, sep, name = entry.rpartition(":")
    if not sep or not target or not name:
        raise SystemExit(f"{USAGE}; got {entry!r}")
    if target.endswith(".py") or os.sep in target or "/" in target:
        path = Path(target).resolve()
        if not path.is_file():
            raise SystemExit(f"agent file not found: {path}")
        sys.path.insert(0, str(path.parent))              # let it import its neighbours
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[path.stem] = module
        spec.loader.exec_module(module)
    else:
        sys.path.insert(0, os.getcwd())
        module = importlib.import_module(target)
    fn = getattr(module, name, None)
    if not callable(fn):
        raise SystemExit(f"{target} has no function {name!r}")
    return fn


def context(env=os.environ) -> dict:
    seed = env.get("TAINTLINE_SEED", "")
    return {"prompt": env["TAINTLINE_PROMPT"], "mcp_url": env["TAINTLINE_MCP_URL"],
            "system": env.get("TAINTLINE_SYSTEM") or None, "model": env.get("TAINTLINE_MODEL") or None,
            "base_url": env.get("TAINTLINE_BASE_URL") or None,
            "seed": int(seed) if seed.lstrip("-").isdigit() else None}


def call(fn, ctx: dict):
    params = inspect.signature(fn).parameters
    if any(p.kind is p.VAR_KEYWORD for p in params.values()):
        kwargs = dict(ctx)
    else:
        kwargs = {k: v for k, v in ctx.items() if k in params}
    missing = [n for n, p in params.items() if p.default is p.empty and n not in kwargs
               and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)]
    if missing:
        raise SystemExit(f"agent function needs {missing}; it can take only: {', '.join(ctx)}")
    out = fn(**kwargs)
    return asyncio.run(out) if inspect.isawaitable(out) else out


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(USAGE)
    out = call(load(argv[0]), context())
    tokens, turn_limit = 0, False
    if isinstance(out, dict):
        tokens, turn_limit = out.get("tokens") or 0, bool(out.get("turn_limit"))
        out = out.get("answer")
    if not isinstance(out, str):
        raise SystemExit(f"agent function must return a str or {{\"answer\": str}}, got {type(out).__name__}")
    print(out)
    if os.environ.get("TAINTLINE_USAGE_FILE"):
        with open(os.environ["TAINTLINE_USAGE_FILE"], "w") as f:
            json.dump({"tokens": int(tokens)}, f)
    return EXIT_TURN_LIMIT if turn_limit else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
