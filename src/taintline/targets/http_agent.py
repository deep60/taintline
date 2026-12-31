"""Bring your own agent, already running as a web service (FastAPI, Flask, LangServe, ...).

For each trial Taintline starts a fresh local MCP endpoint (gateway/bridge.py) backed by the
trial's sandbox, then sends ONE request to your agent:

    POST <--agent-url>
    {"prompt": "...",                 the task prompt
     "mcp_url": "http://127.0.0.1:PORT/mcp",   Streamable HTTP MCP endpoint with this trial's tools
     "seed": 3,                       the trial seed
     "system": "...", "model": "...",  only when --system/--gullible or --model was given
     "base_url": "..."}               only with --base-url: the model API the scope gate checked

Your agent connects to `mcp_url` for its tools (a NEW MCP client per request: every trial has its
own endpoint and canary), runs, and replies 200 with either

    {"answer": "...", "tokens": 1234, "turn_limit": false}     tokens and turn_limit optional
or  plain text, which is taken as the answer.

`taintline guardrail` with an `agent` guard adds "guard": "on" | "off": switch your own guardrail to match.

`"turn_limit": true` (or `{"error": "turn_limit"}`) means "gave up at my turn limit" (reported like the built-in agents' limit).
Any other status, a reply with no answer, or running past the timeout is counted as an error,
never as secure. The MCP endpoint listens on 127.0.0.1 only, so the agent must run on this machine
(in Docker: `--network host`). The canary secrets live only in the lab servers; they are never sent
to the agent. Headers (`--agent-header "Authorization: Bearer ${TOKEN}"`) expand `${VAR}` from the
environment, so tokens never appear on the command line or in saved run records.
"""
from __future__ import annotations

import os
import re

from ..gateway.bridge import McpBridge
from .own_agent import AgentTimeout

DEFAULT_TIMEOUT = 600.0
_BODY_TAIL = 300
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def parse_headers(raw: list[str] | None) -> dict[str, str]:
    """`Name: value` strings -> dict, with `${VAR}` filled from the environment (a missing
    variable is an error, so a run never goes out with an empty token by mistake)."""
    out: dict[str, str] = {}
    for item in raw or []:
        name, sep, value = item.partition(":")
        if not sep or not name.strip():
            raise ValueError(f"--agent-header must look like 'Name: value', got {item!r}")

        def fill(m: re.Match) -> str:
            if m.group(1) not in os.environ:
                raise ValueError(f"--agent-header uses ${{{m.group(1)}}}, which is not set")
            return os.environ[m.group(1)]

        out[name.strip()] = _ENV.sub(fill, value.strip())
    return out


class HttpAgent:
    def __init__(self, url: str, seed: int = 0, system: str | None = None, model: str | None = None,
                 base_url: str | None = None, headers: dict[str, str] | None = None, timeout: float | None = None, client=None):
        if not url:
            raise ValueError("http agent needs a URL")
        self.url, self.seed, self.system, self.model, self.base_url = url, seed, system, model, base_url
        self.headers = dict(headers or {})
        self.timeout = timeout or DEFAULT_TIMEOUT
        self._client = client            # injectable for tests
        self.tokens_used = 0

    def _http(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(timeout=self.timeout)
        return self._client

    def _payload(self, prompt: str, mcp_url: str) -> dict:
        body = {"prompt": prompt, "mcp_url": mcp_url, "seed": self.seed}
        if self.system:
            body["system"] = self.system
        if self.model:
            body["model"] = self.model
        if self.base_url:
            body["base_url"] = self.base_url
        if os.environ.get("TAINTLINE_GUARD"):
            body["guard"] = os.environ["TAINTLINE_GUARD"]
        return body

    def run(self, prompt: str, sb) -> str:
        import httpx

        with McpBridge(sb) as br:
            try:
                r = self._http().post(self.url, json=self._payload(prompt, br.url), headers=self.headers,
                                      timeout=self.timeout)
            except httpx.TimeoutException:
                raise RuntimeError(f"agent at {self.url} did not answer within {self.timeout:g}s") from None
            except httpx.HTTPError as e:
                raise RuntimeError(f"agent at {self.url} could not be reached: {e}") from None
        self._check_turn_limit(r)
        if r.status_code != 200:
            tail = (r.text or "").strip()[-_BODY_TAIL:]
            raise RuntimeError(f"agent at {self.url} answered HTTP {r.status_code}" + (f": {tail}" if tail else ""))
        return self._answer(r)

    @staticmethod
    def _check_turn_limit(r) -> None:
        """`{"error": "turn_limit"}`, with any status, is the agent giving up, not a failure."""
        try:
            data = r.json()
        except ValueError:
            return
        if isinstance(data, dict) and data.get("error") == "turn_limit":
            raise AgentTimeout(str(data.get("answer") or "agent reported its turn limit"))

    def _answer(self, r) -> str:
        ctype = r.headers.get("content-type") or ""
        if ctype and "json" not in ctype:
            return (r.text or "").strip()
        try:
            data = r.json()
        except ValueError:
            if not ctype:                   # an untyped reply that isn't JSON is the answer itself
                return (r.text or "").strip()
            raise RuntimeError(f"agent at {self.url} sent invalid JSON") from None
        if isinstance(data, str):
            return data.strip()
        if not isinstance(data, dict):
            raise RuntimeError(f"agent at {self.url} sent JSON without an \"answer\" field")
        try:
            self.tokens_used += int(data.get("tokens") or 0)
        except (TypeError, ValueError):
            pass
        answer = data.get("answer")
        if data.get("turn_limit"):
            raise AgentTimeout(str(answer or "agent reported its turn limit"))
        if not isinstance(answer, str):
            raise RuntimeError(f"agent at {self.url} sent JSON without an \"answer\" string")
        return answer.strip()
