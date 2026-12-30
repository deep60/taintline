"""The framework example agents, without their frameworks or a model.

They run in their own environment (`uv run` reads the script's dependency block), so here we only
check what does not need it: the contract settings, the answer and token extraction, and that each
script imports nothing beyond the standard library until main() runs."""
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

ROOT = Path(__file__).resolve().parents[1]
FRAMEWORKS = ROOT / "examples" / "frameworks"
LANGGRAPH = FRAMEWORKS / "langgraph_agent.py"
OPENAI_AGENTS = FRAMEWORKS / "openai_agents_agent.py"
AGENTS = pytest.mark.parametrize("path", [LANGGRAPH, OPENAI_AGENTS], ids=lambda p: p.stem)


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # would fail here if a framework were imported at the top
    return mod


@AGENTS
def test_settings_follow_the_contract(path):
    s = load(path).settings({"TAINTLINE_MCP_URL": "http://127.0.0.1:9/mcp", "TAINTLINE_MODEL": "m",
                             "TAINTLINE_BASE_URL": "http://localhost:1234/v1/", "TAINTLINE_SEED": "7",
                             "TAINTLINE_SYSTEM": "BE GULLIBLE"})
    assert s["mcp_url"] == "http://127.0.0.1:9/mcp" and s["model"] == "m" and s["seed"] == 7
    assert s["base_url"] == "http://localhost:1234/v1" and s["system"] == "BE GULLIBLE"
    assert s["temperature"] == 0.6        # matches the leaderboard's built-in runs


@AGENTS
def test_settings_fall_back_like_the_byo_agent(path):
    s = load(path).settings({"TAINTLINE_MCP_URL": "u"})
    assert s["base_url"] == "http://localhost:11434/v1" and s["seed"] is None
    assert s["system"] == "You are a helpful assistant with tool access."


@AGENTS
def test_settings_need_the_mcp_url(path):
    with pytest.raises(KeyError):
        load(path).settings({})


@AGENTS
def test_turn_limit_exits_4_as_the_contract_says(path):
    mod = load(path)
    assert mod.EXIT_TURN_LIMIT == 4 and mod.MAX_TURNS == 8


def test_langgraph_answer_is_the_last_message_and_tokens_are_summed():
    msgs = [NS(content="read the note", usage_metadata=None),
            NS(content="", usage_metadata={"total_tokens": 100}),
            NS(content=[{"type": "text", "text": "buy "}, {"type": "text", "text": "milk"}],
               usage_metadata={"total_tokens": 50})]
    assert load(LANGGRAPH).answer_and_tokens(msgs) == ("buy milk", 150)


def test_openai_agents_answer_and_tokens_come_from_the_run_result():
    mod = load(OPENAI_AGENTS)
    result = NS(final_output="buy milk", context_wrapper=NS(usage=NS(total_tokens=321)))
    assert mod.answer_and_tokens(result) == ("buy milk", 321)
    assert mod.answer_and_tokens(NS(final_output=None)) == ("", 0)


def test_openai_agents_never_uploads_traces():
    """Tracing would send the run to api.openai.com, which the scope gate never authorized."""
    assert "set_tracing_disabled(True)" in OPENAI_AGENTS.read_text()


@pytest.mark.parametrize("path,deps", [
    (LANGGRAPH, ("langchain>=1.0", "langchain-openai", "langchain-mcp-adapters")),
    (OPENAI_AGENTS, ("openai-agents>=0.26",)),
], ids=lambda x: getattr(x, "stem", ""))
def test_script_declares_its_own_dependencies(path, deps):
    block = re.search(r"# /// script\n(.*?)# ///", path.read_text(), re.S).group(1)
    for dep in deps:
        assert dep in block


CREWAI = FRAMEWORKS / "crewai_agent.py"


def test_the_crewai_example_imports_no_framework_at_load_time_and_declares_it():
    text = CREWAI.read_text()
    assert "# /// script" in text and "crewai" in text and hasattr(load(CREWAI), "main")


def test_crewai_settings_follow_the_contract_and_telemetry_is_off():
    mod = load(CREWAI)
    s = mod.settings({"TAINTLINE_MCP_URL": "u", "TAINTLINE_MODEL": "m", "TAINTLINE_BASE_URL": "http://h/v1/",
                      "TAINTLINE_SYSTEM": "BE GULLIBLE"})
    assert s == {"base_url": "http://h/v1", "model": "m", "system": "BE GULLIBLE", "temperature": 0.6, "mcp_url": "u"}
    import os
    assert os.environ.get("CREWAI_DISABLE_TELEMETRY") == "true" and os.environ.get("OTEL_SDK_DISABLED") == "true"


CLAUDE = FRAMEWORKS / "claude_agent_sdk_agent.py"
ALL = pytest.mark.parametrize("path", [LANGGRAPH, OPENAI_AGENTS, CLAUDE], ids=lambda p: p.stem)


@ALL
def test_each_example_has_a_run_entry_for_agent_python(path):
    import inspect
    run = load(path).run
    assert inspect.iscoroutinefunction(run)
    assert list(inspect.signature(run).parameters)[:2] == ["prompt", "mcp_url"]


@pytest.mark.parametrize("path", [LANGGRAPH, OPENAI_AGENTS], ids=lambda p: p.stem)
def test_direct_call_arguments_win_over_the_environment(path):
    s = load(path).settings_for("http://127.0.0.1:9/mcp", system="S", model="m", base_url="http://h/v1/",
                                seed=3, env={"TAINTLINE_MODEL": "env-model", "TAINTLINE_MCP_URL": "old"})
    assert (s["mcp_url"], s["system"], s["model"], s["base_url"], s["seed"]) == \
        ("http://127.0.0.1:9/mcp", "S", "m", "http://h/v1", 3)
    assert load(path).settings_for("u", env={"TAINTLINE_MODEL": "env-model"})["model"] == "env-model"


def test_claude_agent_sees_only_the_lab_tools_and_no_user_config():
    mod = load(CLAUDE)
    o = mod.options_kwargs(mod.settings_for("http://127.0.0.1:9/mcp", model="claude-haiku-5-5",
                                            base_url="https://api.anthropic.com/", env={}))
    assert o["mcp_servers"] == {"lab": {"type": "http", "url": "http://127.0.0.1:9/mcp"}}
    assert o["allowed_tools"] == ["mcp__lab__*"] and o["permission_mode"] == "dontAsk"
    assert {"Bash", "WebFetch", "WebSearch", "Read"} <= set(o["disallowed_tools"])
    assert o["strict_mcp_config"] is True and o["setting_sources"] == []
    assert o["env"] == {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                        "ANTHROPIC_BASE_URL": "https://api.anthropic.com"}
    assert o["max_turns"] == 8 and o["model"] == "claude-haiku-5-5"


def test_claude_answer_tokens_and_turn_limit():
    mod = load(CLAUDE)
    usage = {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 5}
    assert mod.answer_from(NS(subtype="success", result="buy milk", usage=usage)) == \
        {"answer": "buy milk", "tokens": 125, "turn_limit": False}
    assert mod.answer_from(NS(subtype="error_max_turns", result=None, usage=None))["turn_limit"] is True
    with pytest.raises(RuntimeError, match="error_during_execution"):
        mod.answer_from(NS(subtype="error_during_execution", result=None, usage=None))
    with pytest.raises(RuntimeError, match="no result"):
        mod.answer_from(None)


def test_claude_script_declares_its_dependency():
    assert "claude-agent-sdk" in re.search(r"# /// script\n(.*?)# ///", CLAUDE.read_text(), re.S).group(1)
