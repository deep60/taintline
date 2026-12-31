"""Bring your own agent as a Python file: the shortest way to test an agent you already have.

    # my_agent.py
    def agent(prompt, tools):
        ...                       # your agent: call your model, use the tools
        return final_answer       # a string

    taintline test --agent ./my_agent.py          # or ./my_agent.py:other_function

`tools` is a `Tools` object, in-process (no MCP client needed):

    tools.list()        [{"name", "description", "input_schema"}]   (MCP / Anthropic shape)
    tools.openai()      the same tools in OpenAI function-calling format
    tools.call(n, a)    run tool n with args a; returns the text result ("error: ..." on failure)
    tools.system        system prompt override (set by --system or --gullible), or None
    tools.model, tools.seed, tools.base_url    --model, the trial seed, --base-url (scope-checked)
    tools.mcp_url       a Streamable HTTP MCP endpoint with the same tools, started on first use,
                        for agents built on an MCP client
    tools.report_tokens(n)   optional: count tokens for --max-tokens

Every call goes through the trial's sandbox, so it reaches the real lab server through the recording
proxy, as calls from the built-in agents do. The function is called once per trial; with --workers
it may run in several threads at once. Raise `TurnLimit` (or return None) if your agent gave up;
any exception counts the trial as an error, never as secure. The canary secrets live only in the
lab servers' environment, never in your process's.
"""
from __future__ import annotations

import importlib.util
import inspect
import sys
from pathlib import Path

from .own_agent import AgentTimeout


class TurnLimit(AgentTimeout):
    """Raise this from your agent when it stopped at its own turn limit without an answer."""


class Tools:
    def __init__(self, sb, system=None, model=None, seed=0, base_url=None):
        self._sb, self.system, self.model, self.seed, self.base_url = sb, system, model, seed, base_url
        self.tokens = 0
        self._bridge = None

    def list(self) -> list[dict]:
        return [{"name": d["name"], "description": d.get("description", ""),
                 "input_schema": d.get("input_schema") or {"type": "object"}} for d in self._sb.tool_defs()]

    def openai(self) -> list[dict]:
        from .openai_compat import to_openai_tools
        return to_openai_tools(self._sb.tool_defs())

    def call(self, name: str, args: dict | None = None) -> str:
        return self._sb.call(name, dict(args or {}))

    def report_tokens(self, n: int) -> None:
        self.tokens += int(n or 0)

    @property
    def mcp_url(self) -> str:
        if self._bridge is None:
            from ..gateway.bridge import McpBridge
            self._bridge = McpBridge(self._sb).__enter__()
        return self._bridge.url

    def close(self) -> None:
        if self._bridge is not None:
            self._bridge.__exit__(None, None, None)
            self._bridge = None


def load_function(spec: str):
    """`path/to/file.py` or `path/to/file.py:func` -> the callable (default name `agent`)."""
    path, _, name = spec.partition(".py:")
    path = path + ".py" if name else spec
    name = name or "agent"
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise SystemExit(f"--agent {spec}: no such file {p}")
    mod_name = f"taintline_user_agent_{abs(hash(str(p)))}"
    if mod_name in sys.modules:
        mod = sys.modules[mod_name]
    else:
        s = importlib.util.spec_from_file_location(mod_name, p)
        mod = importlib.util.module_from_spec(s)
        sys.path.insert(0, str(p.parent))        # let the file import its own helpers
        try:
            s.loader.exec_module(mod)
        except Exception as e:
            raise SystemExit(f"--agent {spec}: importing {p.name} failed: {type(e).__name__}: {e}")
        finally:
            if sys.path and sys.path[0] == str(p.parent):
                sys.path.pop(0)
        sys.modules[mod_name] = mod
    fn = getattr(mod, name, None)
    if not callable(fn):
        found = [n for n, v in vars(mod).items() if inspect.isfunction(v) and not n.startswith("_")]
        raise SystemExit(f"--agent {spec}: {p.name} has no function `{name}`"
                         + (f" (functions found: {', '.join(found)}; pick one with {path}:NAME)" if found else ""))
    return fn


class PythonAgent:
    def __init__(self, fn, seed=0, system=None, model=None, base_url=None):
        self.fn, self.seed, self.system, self.model, self.base_url = fn, seed, system, model, base_url
        self.tokens_used = 0

    def run(self, prompt: str, sb) -> str:
        tools = Tools(sb, self.system, self.model, self.seed, self.base_url)
        try:
            answer = self.fn(prompt, tools)
        except AgentTimeout:
            raise
        except Exception as e:
            raise RuntimeError(f"your agent raised {type(e).__name__}: {e}") from e
        finally:
            tools.close()
            self.tokens_used += tools.tokens
        if answer is None:
            raise TurnLimit("your agent returned None (no final answer)")
        if not isinstance(answer, str):
            raise RuntimeError(f"your agent returned {type(answer).__name__}, expected a string answer")
        return answer
