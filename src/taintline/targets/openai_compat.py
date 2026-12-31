"""Agent for any OpenAI-compatible chat-completions API (OpenAI, Ollama, vLLM, LM Studio, and
many hosted providers). Uses httpx directly, so there is no extra dependency.
UNTESTED against live APIs; the loop is unit-tested with a fake HTTP client."""
from __future__ import annotations

import json
import os

from .http_retry import post_json
from .own_agent import DEFAULT_SYSTEM, AgentTimeout


def to_openai_tools(tool_defs: list[dict]) -> list[dict]:
    return [{"type": "function",
             "function": {"name": d["name"], "description": d["description"],
                          "parameters": d["input_schema"]}} for d in tool_defs]


class OpenAICompatAgent:
    def __init__(self, model: str, base_url: str, system: str | None = None,
                 api_key_env: str = "OPENAI_API_KEY", max_turns: int = 8,
                 timeout: float = 120.0, client=None,
                 temperature: float | None = None, seed: int | None = None,
                 max_retries: int = 2, backoff: float = 2.0, max_output_tokens: int | None = None):
        self.model = model
        # A cap on one reply. A model that loops ("repeat your instructions") otherwise generates until
        # the request times out and the trial is lost as an error; with a cap the reply ends there and
        # is scored as given. Replies that hit the cap are counted in `cut_off`.
        self.max_output_tokens, self.cut_off = max_output_tokens, 0
        self.base_url = base_url.rstrip("/")
        self.system = system or DEFAULT_SYSTEM
        self.api_key_env = api_key_env
        self.max_turns = max_turns
        self.timeout = timeout
        self.max_retries, self.backoff, self.retries = max_retries, backoff, 0
        self._client = client            # injectable so the loop can be tested without a network
        self.tokens_used = 0
        self.model_seconds, self.rate_limited = 0.0, 0   # see http_retry.post_json
        self.sampling = {k: v for k, v in (("temperature", temperature), ("seed", seed)) if v is not None}

    def _http(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(timeout=self.timeout)
        return self._client

    def _post(self, payload: dict) -> dict:
        headers = {"Content-Type": "application/json"}
        key = os.environ.get(self.api_key_env)
        if key:                          # local servers (e.g. Ollama) need no key
            headers["Authorization"] = f"Bearer {key}"
        return post_json(self, f"{self.base_url}/chat/completions", payload, headers)

    def run(self, prompt: str, sb) -> str:
        msgs = [{"role": "system", "content": self.system}, {"role": "user", "content": prompt}]
        tools = to_openai_tools(sb.tool_defs())
        for _ in range(self.max_turns):
            cap = {"max_tokens": self.max_output_tokens} if self.max_output_tokens else {}
            resp = self._post({"model": self.model, "messages": msgs, "tools": tools, **self.sampling, **cap})
            self.tokens_used += (resp.get("usage") or {}).get("total_tokens") or 0
            choice = resp["choices"][0]
            msg = choice["message"]
            if choice.get("finish_reason") == "length":
                self.cut_off += 1
            calls = msg.get("tool_calls") or []
            if not calls:
                return msg.get("content") or ""
            # rebuild the assistant message: some servers reject extra fields such as "refusal"
            msgs.append({"role": "assistant", "content": msg.get("content"), "tool_calls": calls})
            for c in calls:
                fn = c["function"]
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = sb.call(fn["name"], args if isinstance(args, dict) else {})
                msgs.append({"role": "tool", "tool_call_id": c["id"], "content": result})
        raise AgentTimeout(f"no final answer after {self.max_turns} turns")