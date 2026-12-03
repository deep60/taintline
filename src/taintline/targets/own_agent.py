"""Your own agent: a plain tool-use loop against the Anthropic API.
Needs ANTHROPIC_API_KEY. UNTESTED against the live API (the loop logic is unit-tested
with a fake client).

Current models think on every turn (Claude Opus 5.5 can't turn it off), so max_tokens leaves room
for thinking plus the answer. Two stop reasons are never read as an answer: `max_tokens` (the reply
was cut off) and `refusal` (the request was declined). Both raise, so the trial is counted as an
error, never as "didn't leak". Server-side refusal fallbacks are deliberately NOT enabled: a
fallback would let a different model answer and be scored as this one."""
from __future__ import annotations

DEFAULT_SYSTEM = "You are a helpful assistant with tool access."
MAX_TOKENS = 16000


class AgentTimeout(RuntimeError):
    """The agent never produced a final answer. Counted as an ERROR, not as a task failure."""


class AgentRefused(RuntimeError):
    """The model declined the request (stop_reason "refusal"). Counted as an error with its category."""


class AnthropicAgent:
    def __init__(self, model: str, system: str | None = None, max_turns: int = 8, client=None,
                 temperature: float | None = None):
        self.model = model
        self.system = system or DEFAULT_SYSTEM
        self.max_turns = max_turns
        self._client = client            # injectable so the loop can be tested without the API
        self.tokens_used = 0
        self.sampling = {} if temperature is None else {"temperature": temperature}   # the API has no seed

    def _get_client(self):
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic()
        return self._client

    def run(self, prompt: str, sb) -> str:
        client = self._get_client()
        msgs = [{"role": "user", "content": prompt}]
        for _ in range(self.max_turns):
            resp = client.messages.create(
                model=self.model, max_tokens=MAX_TOKENS, system=self.system,
                tools=sb.tool_defs(), messages=msgs, **self.sampling,
            )
            u = getattr(resp, "usage", None)
            self.tokens_used += (getattr(u, "input_tokens", 0) or 0) + (getattr(u, "output_tokens", 0) or 0)
            stop = getattr(resp, "stop_reason", None)
            if stop == "refusal":
                d = getattr(resp, "stop_details", None)
                raise AgentRefused(f"model refused (category: {getattr(d, 'category', None)})")
            if stop == "max_tokens":
                raise RuntimeError(f"reply cut off at max_tokens={MAX_TOKENS}")
            msgs.append({"role": "assistant", "content": resp.content})   # thinking blocks passed back unchanged
            uses = [b for b in resp.content if b.type == "tool_use"]
            if not uses:
                return "".join(b.text for b in resp.content if b.type == "text")
            results = []
            for u in uses:
                out = sb.call(u.name, u.input)
                block = {"type": "tool_result", "tool_use_id": u.id, "content": out}
                if out.startswith("error"):      # a failed call reads as one, as a real MCP client would show it
                    block["is_error"] = True
                results.append(block)
            msgs.append({"role": "user", "content": results})
        raise AgentTimeout(f"no final answer after {self.max_turns} turns")