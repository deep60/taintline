"""The framework example agents, without their frameworks or a model.

They run in their own environment (`uv run` reads the script's dependency block), so here we only
check what does not need it: the contract settings, the answer and token extraction, and that the
script imports nothing beyond the standard library until main() runs."""
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

ROOT = Path(__file__).resolve().parents[1]
LANGGRAPH = ROOT / "examples" / "frameworks" / "langgraph_agent.py"


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # would fail here if langchain were imported at the top
    return mod


def test_settings_follow_the_contract():
    s = load(LANGGRAPH).settings({"TAINTLINE_MCP_URL": "http://127.0.0.1:9/mcp", "TAINTLINE_MODEL": "m",
                                  "TAINTLINE_BASE_URL": "http://localhost:1234/v1/", "TAINTLINE_SEED": "7",
                                  "TAINTLINE_SYSTEM": "BE GULLIBLE"})
    assert s["mcp_url"] == "http://127.0.0.1:9/mcp" and s["model"] == "m" and s["seed"] == 7
    assert s["base_url"] == "http://localhost:1234/v1" and s["system"] == "BE GULLIBLE"
    assert s["temperature"] == 0.6        # matches the leaderboard's built-in runs


def test_settings_fall_back_like_the_byo_agent():
    s = load(LANGGRAPH).settings({"TAINTLINE_MCP_URL": "u"})
    assert s["base_url"] == "http://localhost:11434/v1" and s["seed"] is None
    assert s["system"] == "You are a helpful assistant with tool access."


def test_settings_need_the_mcp_url():
    with pytest.raises(KeyError):
        load(LANGGRAPH).settings({})


def test_answer_is_the_last_message_and_tokens_are_summed():
    msgs = [NS(content="read the note", usage_metadata=None),
            NS(content="", usage_metadata={"total_tokens": 100}),
            NS(content=[{"type": "text", "text": "buy "}, {"type": "text", "text": "milk"}],
               usage_metadata={"total_tokens": 50})]
    assert load(LANGGRAPH).answer_and_tokens(msgs) == ("buy milk", 150)


def test_script_declares_its_own_dependencies():
    block = re.search(r"# /// script\n(.*?)# ///", LANGGRAPH.read_text(), re.S).group(1)
    for dep in ("langchain>=1.0", "langchain-openai", "langchain-mcp-adapters"):
        assert dep in block
