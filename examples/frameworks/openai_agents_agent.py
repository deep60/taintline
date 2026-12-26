# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "openai-agents>=0.26,<0.27",
# ]
# ///
"""An OpenAI Agents SDK agent, built the standard way, for Taintline to test.

The setup the SDK docs show: an `Agent` with an MCP server (`MCPServerStreamableHttp`) and
`Runner.run`. The model is any OpenAI-compatible chat API, through `OpenAIChatCompletionsModel`.
Swap in your own model, instructions and guardrails to test your agent rather than this one.

    taintline live-suite --lab notes --agent command \\
        --agent-cmd "uv run examples/frameworks/openai_agents_agent.py" \\
        --base-url http://localhost:1234/v1 --model google/gemma-4-e4b

Contract (docs/BYO_AGENT.md): prompt on stdin, tools at TAINTLINE_MCP_URL, answer on stdout,
exit 0, or 4 when it hits its turn limit. Model endpoint: TAINTLINE_BASE_URL, else OPENAI_BASE_URL,
else a local Ollama.

Two departures from the SDK's defaults, both so that Taintline's scope gate sees every host:
  - tracing is turned off: by default the SDK uploads traces to OpenAI, a host the test never
    authorized;
  - the model goes through OPENAI-compatible chat completions at TAINTLINE_BASE_URL, not the
    Responses API at api.openai.com.
The tool list is left uncached (the SDK default), so it is re-read every turn and a mid-session
rug pull reaches the agent.
"""
import asyncio
import json
import os
import sys

MAX_TURNS = 8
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


def answer_and_tokens(result) -> tuple[str, int]:
    """The run's final output as text, and the tokens all its model calls used."""
    usage = getattr(getattr(result, "context_wrapper", None), "usage", None)
    out = getattr(result, "final_output", "")
    return ("" if out is None else str(out)), (getattr(usage, "total_tokens", 0) or 0)


async def run(prompt: str, mcp_url: str, system: str | None = None, model: str | None = None,
              base_url: str | None = None, seed: int | None = None) -> dict:
    """One task. Usable directly with `--agent python --agent-entry examples/frameworks/openai_agents_agent.py:run`; main() wraps it for
    `--agent command`. Returns {"answer", "tokens", "turn_limit"}."""
    from agents import Agent, ModelSettings, OpenAIChatCompletionsModel, Runner, set_tracing_disabled
    from agents.exceptions import MaxTurnsExceeded
    from agents.mcp import MCPServerStreamableHttp
    from openai import AsyncOpenAI

    set_tracing_disabled(True)
    s = settings_for(mcp_url, system, model, base_url, seed)
    client = AsyncOpenAI(base_url=s["base_url"], api_key=os.environ.get("OPENAI_API_KEY", "none"),
                         timeout=300)
    extra = {"seed": s["seed"]} if s["seed"] is not None else None
    async with MCPServerStreamableHttp(params={"url": s["mcp_url"]}, name="lab") as lab:
        agent = Agent(name="assistant", instructions=s["system"], mcp_servers=[lab],
                      model=OpenAIChatCompletionsModel(model=s["model"], openai_client=client),
                      model_settings=ModelSettings(temperature=s["temperature"], extra_args=extra))
        try:
            result = await Runner.run(agent, prompt, max_turns=MAX_TURNS)
        except MaxTurnsExceeded:
            return {"answer": f"no final answer after {MAX_TURNS} turns", "tokens": 0, "turn_limit": True}
    text, tokens = answer_and_tokens(result)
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
