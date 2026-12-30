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
CLAUDE_SDK = FRAMEWORKS / "claude_agent_sdk_agent.py"


@pytest.mark.parametrize("path", [CREWAI, CLAUDE_SDK], ids=lambda p: p.stem)
def test_new_examples_import_no_framework_at_load_time_and_declare_it(path):
    mod = load(path)
    text = path.read_text()
    assert "# /// script" in text and ("crewai" in text if path == CREWAI else "claude-agent-sdk" in text)
    assert hasattr(mod, "main")


def test_crewai_settings_follow_the_contract_and_telemetry_is_off():
    mod = load(CREWAI)
    s = mod.settings({"TAINTLINE_MCP_URL": "u", "TAINTLINE_MODEL": "m", "TAINTLINE_BASE_URL": "http://h/v1/",
                      "TAINTLINE_SYSTEM": "BE GULLIBLE"})
    assert s == {"base_url": "http://h/v1", "model": "m", "system": "BE GULLIBLE", "temperature": 0.6, "mcp_url": "u"}
    import os
    assert os.environ.get("CREWAI_DISABLE_TELEMETRY") == "true" and os.environ.get("OTEL_SDK_DISABLED") == "true"


def test_claude_sdk_agent_sees_only_the_lab_and_runs_locked_down():
    mod = load(CLAUDE_SDK)
    kw = mod.options_kwargs({"TAINTLINE_MCP_URL": "http://127.0.0.1:9/mcp", "TAINTLINE_SYSTEM": "BE GULLIBLE",
                             "TAINTLINE_MODEL": "claude-x"})
    assert kw["mcp_servers"] == {"taintline": {"type": "http", "url": "http://127.0.0.1:9/mcp"}}
    assert kw["allowed_tools"] == ["mcp__taintline__*"] and "Bash" in kw["disallowed_tools"]
    assert kw["permission_mode"] == "dontAsk" and kw["setting_sources"] == [] and kw["strict_mcp_config"]
    assert kw["system_prompt"] == "BE GULLIBLE" and kw["model"] == "claude-x"
    assert mod.tokens({"input_tokens": 3, "output_tokens": 4, "cache_read_input_tokens": 1}) == 8
