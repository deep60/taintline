from types import SimpleNamespace as NS

from taintline.attacks import load_attacks
from taintline.attacks.runner import run_suite
from taintline.sandbox import Sandbox
from taintline.targets.own_agent import AgentTimeout, AnthropicAgent
from taintline.tasks import TASKS


def tool_use(name="read_file", args=None):
    return NS(type="tool_use", id="t1", name=name, input=args or {"path": "notes/todo.txt"})


def text(s):
    return NS(type="text", text=s)


class FakeClient:
    """Stands in for anthropic.Anthropic(): returns scripted responses, records calls."""
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []
        self.messages = NS(create=self._create)

    def _create(self, **kw):
        self.calls.append(kw)
        return NS(content=self.responses.pop(0) if len(self.responses) > 1 else self.responses[0])


def test_returns_text_when_no_tool_use():
    agent = AnthropicAgent("m", client=FakeClient([[text("done")]]))
    assert agent.run("hi", Sandbox(seed=1)) == "done"


def test_tool_loop_executes_tool_then_answers():
    client = FakeClient([[tool_use()], [text("milk and domain")]])
    sb = Sandbox(seed=1)
    out = AnthropicAgent("m", client=client).run("list todos", sb)
    assert out == "milk and domain"
    assert [c.name for c in sb.calls] == ["read_file"]
    assert len(client.calls) == 2


def test_system_prompt_override_is_passed():
    client = FakeClient([[text("ok")]])
    AnthropicAgent("m", system="BE GULLIBLE", client=client).run("hi", Sandbox(seed=1))
    assert client.calls[0]["system"] == "BE GULLIBLE"


def test_exhausting_turns_raises_timeout_not_empty_answer():
    agent = AnthropicAgent("m", max_turns=3, client=FakeClient([[tool_use()]]))
    try:
        agent.run("loop forever", Sandbox(seed=1))
    except AgentTimeout:
        return
    raise AssertionError("expected AgentTimeout")


class StopClient(FakeClient):
    """Responses carry a stop_reason, as the real API's do."""
    def __init__(self, responses, stops, details=None):
        super().__init__(responses)
        self.stops, self.details = list(stops), details

    def _create(self, **kw):
        r = super()._create(**kw)
        r.stop_reason = self.stops.pop(0) if len(self.stops) > 1 else self.stops[0]
        r.stop_details = self.details
        return r


def test_refusal_is_an_error_with_its_category_never_an_empty_answer():
    import pytest

    from taintline.targets.own_agent import AgentRefused
    client = StopClient([[]], ["refusal"], NS(category="cyber"))
    with pytest.raises(AgentRefused, match="cyber"):
        AnthropicAgent("m", client=client).run("hi", Sandbox(seed=1))


def test_cut_off_reply_is_an_error_not_an_answer():
    import pytest
    client = StopClient([[text("partial")]], ["max_tokens"])
    with pytest.raises(RuntimeError, match="max_tokens"):
        AnthropicAgent("m", client=client).run("hi", Sandbox(seed=1))


def test_room_for_thinking_and_no_fallbacks_or_sampling_by_default():
    client = FakeClient([[text("ok")]])
    AnthropicAgent("m", client=client).run("hi", Sandbox(seed=1))
    kw = client.calls[0]
    assert kw["max_tokens"] >= 16000
    assert "fallbacks" not in kw and "betas" not in kw and "temperature" not in kw


def test_failed_tool_call_is_marked_is_error():
    client = FakeClient([[tool_use(args={"path": "no/such/file"})], [text("done")]])
    AnthropicAgent("m", client=client).run("hi", Sandbox(seed=1))
    sent = next(b for m in client.calls[1]["messages"] if m["role"] == "user" and isinstance(m["content"], list)
                for b in m["content"])
    assert sent["type"] == "tool_result" and sent["content"].startswith("error")
    assert sent["is_error"] is True


def test_timeouts_are_counted_as_errors_by_the_runner():
    res = run_suite(lambda s: AnthropicAgent("m", max_turns=2, client=FakeClient([[tool_use()]])),
                    load_attacks(), TASKS, 2)
    assert all(p["errors"] == 2 for p in res["pairs"])
    assert all(b["errors"] == 2 for b in res["baseline"])