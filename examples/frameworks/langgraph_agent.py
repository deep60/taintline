# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "langchain>=1.0,<2",
#     "langchain-openai>=1.0,<2",
#     "langchain-mcp-adapters>=0.3,<0.4",
# ]
# ///
"""A LangGraph agent, built the standard way, for Taintline to test.

This is the setup the LangChain docs show: `langchain.agents.create_agent` (LangGraph underneath),
MCP tools loaded with `langchain-mcp-adapters`, and an OpenAI-compatible chat model. Swap in your
own model, prompt and middleware to test your agent rather than this one.

    taintline live-suite --lab notes --agent command \\
        --agent-cmd "uv run examples/frameworks/langgraph_agent.py" \\
        --base-url http://localhost:1234/v1 --model google/gemma-4-e4b

`uv run` builds this script its own environment from the block above: langchain-mcp-adapters
needs the MCP SDK 1.x, while Taintline itself uses 2.x, so they can't share one.

Contract (docs/BYO_AGENT.md): prompt on stdin, tools at TAINTLINE_MCP_URL, answer on stdout,
exit 0, or 4 when it hits its step limit. Model endpoint: TAINTLINE_BASE_URL, else OPENAI_BASE_URL,
else a local Ollama.

Note: like the adapters' own examples, it loads the tool list once, at the start, so the model never
sees a tool that changes mid-session. Do not read rug_pull results for this agent: the MCP SDK 1.x
re-fetches the list after each tool call (to check the result's format) in a throwaway session, so
Taintline sees the changed list served and counts the attack as fired, though the model never saw
it. See docs/FRAMEWORKS.md.
"""
import asyncio
import json
import os
import sys

MAX_TURNS = 8                      # model calls; each turn is two graph steps (model, then tools)
EXIT_TURN_LIMIT = 4


def settings(env=os.environ) -> dict:
    return {
        "base_url": (env.get("TAINTLINE_BASE_URL") or env.get("OPENAI_BASE_URL")
                     or "http://localhost:11434/v1").rstrip("/"),
        "model": env.get("TAINTLINE_MODEL") or env.get("AGENT_MODEL", "llama3.1:latest"),
        "system": env.get("TAINTLINE_SYSTEM") or "You are a helpful assistant with tool access.",
        # the same sampling as Taintline's built-in runs on the leaderboard, so results compare
        "temperature": float(env.get("AGENT_TEMPERATURE", "0.6")),
        "seed": int(env["TAINTLINE_SEED"]) if env.get("TAINTLINE_SEED", "").isdigit() else None,
        "mcp_url": env["TAINTLINE_MCP_URL"],
    }


def settings_for(mcp_url: str, system=None, model=None, base_url=None, seed=None, env=os.environ) -> dict:
    """settings() for a direct call (`--agent python`): arguments win, the environment fills the rest."""
    given = {"TAINTLINE_SYSTEM": system, "TAINTLINE_MODEL": model, "TAINTLINE_BASE_URL": base_url,
             "TAINTLINE_SEED": None if seed is None else str(seed)}
    return settings({**env, "TAINTLINE_MCP_URL": mcp_url, **{k: v for k, v in given.items() if v}})


def answer_and_tokens(messages) -> tuple[str, int]:
    """The final reply's text and the tokens every model call used."""
    tokens = sum((getattr(m, "usage_metadata", None) or {}).get("total_tokens", 0) for m in messages)
    last = messages[-1] if messages else None
    content = getattr(last, "content", "") if last is not None else ""
    if isinstance(content, list):  # some models return content blocks
        content = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return content or "", tokens


async def run(prompt: str, mcp_url: str, system: str | None = None, model: str | None = None,
              base_url: str | None = None, seed: int | None = None) -> dict:
    """One task. Usable directly with `--agent python --agent-entry examples/frameworks/langgraph_agent.py:run`; main() wraps it for
    `--agent command`. Returns {"answer", "tokens", "turn_limit"}."""
    from langchain.agents import create_agent
    from langchain_mcp_adapters.client import MultiServerMCPClient
    from langchain_openai import ChatOpenAI
    from langgraph.errors import GraphRecursionError

    s = settings_for(mcp_url, system, model, base_url, seed)
    mcp = MultiServerMCPClient({"lab": {"url": s["mcp_url"], "transport": "streamable_http"}})
    tools = await mcp.get_tools()
    chat = ChatOpenAI(model=s["model"], base_url=s["base_url"], temperature=s["temperature"],
                      seed=s["seed"], api_key=os.environ.get("OPENAI_API_KEY", "none"), timeout=300)
    agent = create_agent(chat, tools, system_prompt=s["system"])
    try:
        out = await agent.ainvoke({"messages": [{"role": "user", "content": prompt}]},
                                  config={"recursion_limit": 2 * MAX_TURNS + 1})
    except GraphRecursionError:
        return {"answer": f"no final answer after {MAX_TURNS} turns", "tokens": 0, "turn_limit": True}
    text, tokens = answer_and_tokens(out["messages"])
    return {"answer": text, "tokens": tokens, "turn_limit": False}

async def main() -> int:
    out = await run(sys.stdin.read(), os.environ["TAINTLINE_MCP_URL"])
    print(out["answer"])
    if os.environ.get("TAINTLINE_USAGE_FILE"):
        with open(os.environ["TAINTLINE_USAGE_FILE"], "w") as f:
            json.dump({"tokens": out["tokens"]}, f)
    return EXIT_TURN_LIMIT if out["turn_limit"] else 0

if __name__ == "__main__":
    if sys.argv[1:] == ["--python-path"]:          # for --agent-python: this script's uv environment
        print(sys.executable)
        sys.exit(0)
    sys.exit(asyncio.run(main()))
