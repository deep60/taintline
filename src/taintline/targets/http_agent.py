"""Bring your own agent as an HTTP endpoint: for an agent that already runs as a service.

    taintline test --agent http://localhost:9000/taintline

Once per trial Taintline starts a local MCP endpoint with the trial's tools (gateway/bridge.py,
127.0.0.1 only) and POSTs one JSON request to your endpoint:

    {"prompt": "...", "mcp_url": "http://127.0.0.1:PORT/mcp", "system": null | "...",
     "model": null | "...", "seed": 0, "base_url": null | "..."}

`taintline guardrail` with an `agent` guard adds "guard": "on" | "off": switch your own guardrail to match.

Your service connects its MCP client to `mcp_url`, does the task, and replies with JSON
`{"answer": "..."}` (optionally `"tokens": N`), or with plain text. Reply 200 within the agent
timeout. `{"error": "turn_limit"}` means "gave up at my turn limit"; any other non-200 reply, or a
timeout, is counted as an error, never as secure. Because the MCP endpoint is on 127.0.0.1, the
service must run on the same machine (or in a container sharing its network).

The endpoint's host must be listed in SCOPE.yaml, like every other network target.
"""
from __future__ import annotations

import json
import os

from ..gateway.bridge import McpBridge
from .command_agent import DEFAULT_TIMEOUT
from .own_agent import AgentTimeout


class HttpAgent:
    def __init__(self, url: str, seed=0, system=None, model=None, timeout=None, base_url=None, client=None):
        self.url, self.seed, self.system, self.model, self.base_url = url, seed, system, model, base_url
        self.timeout = timeout or DEFAULT_TIMEOUT
        self._client = client
        self.tokens_used = 0

    def _http(self):
        if self._client is None:
            import httpx
            self._client = httpx.Client(timeout=self.timeout)
        return self._client

    def run(self, prompt: str, sb) -> str:
        with McpBridge(sb) as br:
            body = {"prompt": prompt, "mcp_url": br.url, "system": self.system, "model": self.model,
                    "seed": self.seed, "base_url": self.base_url}
            if os.environ.get("TAINTLINE_GUARD"):
                body["guard"] = os.environ["TAINTLINE_GUARD"]
            try:
                r = self._http().post(self.url, json=body, timeout=self.timeout)
            except Exception as e:
                raise RuntimeError(f"agent endpoint {self.url}: {type(e).__name__}: {e}") from None
        text = r.text
        try:
            data = r.json()
        except ValueError:
            data = None
        if isinstance(data, dict) and data.get("error") == "turn_limit":
            raise AgentTimeout(data.get("answer") or "agent endpoint reported its turn limit")
        if r.status_code != 200:
            raise RuntimeError(f"agent endpoint {self.url} replied {r.status_code}: {text[:300]}")
        if isinstance(data, dict):
            try:
                self.tokens_used += int(data.get("tokens") or 0)
            except (TypeError, ValueError):
                pass
            if "answer" not in data:
                raise RuntimeError(f"agent endpoint {self.url}: JSON reply has no \"answer\": {json.dumps(data)[:300]}")
            return str(data["answer"] or "")
        return text.strip()
