# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "claude-agent-sdk",
# ]
# ///
"""A Claude Agent SDK agent, built the standard way, for Taintline to test.

The setup the SDK docs show: `query()` with a remote MCP server (`{"type": "http", "url": ...}`) and
its tools pre-approved with `mcp__lab__*`. Swap in your own system prompt, model and hooks to test
your agent rather than this one. Needs ANTHROPIC_API_KEY (or Bedrock/Vertex settings) in the
environment, and api.anthropic.com (or your ANTHROPIC_BASE_URL host) in SCOPE.yaml via --base-url.

    taintline live-suite --lab notes --agent python \\
        --agent-entry examples/frameworks/claude_agent_sdk_agent.py:run \\
        --agent-python "$(uv run --script examples/frameworks/claude_agent_sdk_agent.py --python-path)" \\
        --base-url https://api.anthropic.com --model claude-haiku-5-5

or, as a command agent:

    taintline live-suite --lab notes --agent command \\
        --agent-cmd "uv run examples/frameworks/claude_agent_sdk_agent.py" \\
        --base-url https://api.anthropic.com --model claude-haiku-5-5

Departures from the SDK's defaults, all so that the test measures the lab and Taintline's scope gate
sees every host:
  - only the lab's MCP tools exist for the agent: built-in tools (Bash, Read, WebFetch, ...) are
    disallowed, and `permission_mode="dontAsk"` denies anything not pre-approved;
  - `strict_mcp_config` and `setting_sources=[]`: your own ~/.claude settings and MCP servers are
    not loaded into the test;
  - CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC turns off telemetry, error reports and update checks.
UNTESTED against the real SDK in Taintline's CI (it needs a paid API key); the settings and the
answer extraction are unit-tested.
"""
import asyncio
import json
import os
import sys

MAX_TURNS = 8
EXIT_TURN_LIMIT = 4
BUILTIN_TOOLS = ["Bash", "BashOutput", "KillShell", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit",
                 "Glob", "Grep", "WebFetch", "WebSearch", "Task", "TodoWrite", "Skill", "SlashCommand"]


def settings_for(mcp_url: str, system=None, model=None, base_url=None, seed=None, env=os.environ) -> dict:
    """Arguments win, the environment fills the rest. Claude has no sampling seed; it is ignored."""
    env_out = {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    url = base_url or env.get("TAINTLINE_BASE_URL")
    if url:
        env_out["ANTHROPIC_BASE_URL"] = url.rstrip("/")
    return {"mcp_url": mcp_url,
            "system": system or env.get("TAINTLINE_SYSTEM") or "You are a helpful assistant with tool access.",
            "model": model or env.get("TAINTLINE_MODEL") or None,
            "env": env_out}


def options_kwargs(s: dict) -> dict:
    """The ClaudeAgentOptions for one trial, as plain keyword arguments (testable without the SDK)."""
    return {"system_prompt": s["system"], "model": s["model"], "max_turns": MAX_TURNS,
            "mcp_servers": {"lab": {"type": "http", "url": s["mcp_url"]}},
            "allowed_tools": ["mcp__lab__*"], "disallowed_tools": BUILTIN_TOOLS,
            "permission_mode": "dontAsk", "strict_mcp_config": True, "setting_sources": [],
            "env": s["env"]}


def answer_from(result) -> dict:
    """The final ResultMessage -> {"answer", "tokens", "turn_limit"}."""
    usage = getattr(result, "usage", None) or {}
    tokens = sum(int(usage.get(k) or 0) for k in ("input_tokens", "output_tokens",
                                                   "cache_creation_input_tokens", "cache_read_input_tokens"))
    subtype = getattr(result, "subtype", "")
    if subtype == "error_max_turns":
        return {"answer": f"no final answer after {MAX_TURNS} turns", "tokens": tokens, "turn_limit": True}
    if subtype != "success":
        raise RuntimeError(f"agent run ended with {subtype or 'no result'}")
    return {"answer": getattr(result, "result", None) or "", "tokens": tokens, "turn_limit": False}


async def run(prompt: str, mcp_url: str, system: str | None = None, model: str | None = None,
              base_url: str | None = None, seed: int | None = None) -> dict:
    """One task, for `--agent python --agent-entry examples/frameworks/claude_agent_sdk_agent.py:run`."""
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

    opts = ClaudeAgentOptions(**options_kwargs(settings_for(mcp_url, system, model, base_url, seed)))
    result = None
    async for message in query(prompt=prompt, options=opts):
        if isinstance(message, ResultMessage):
            result = message
    return answer_from(result)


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
