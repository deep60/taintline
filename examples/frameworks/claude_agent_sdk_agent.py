# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "claude-agent-sdk",
# ]
# ///
"""A Claude Agent SDK agent for Taintline to test.

`query()` with the lab's tools as a Streamable HTTP MCP server (`{"type": "http", "url": ...}`),
every built-in tool (Bash, Read, Write, WebFetch, ...) removed so the agent has only the lab's tools,
and `permission_mode="dontAsk"` so nothing that wasn't allowed runs unattended.

    export ANTHROPIC_API_KEY=...        # in your shell; never in a file
    taintline test --agent-cmd "uv run examples/frameworks/claude_agent_sdk_agent.py" \\
        --model claude-sonnet-5-6

Add api.anthropic.com to SCOPE.yaml: Taintline can't see this process's model host, so the scope
is yours to keep honest. Contract (docs/BYO_AGENT.md): prompt on stdin, tools at TAINTLINE_MCP_URL,
answer on stdout, exit 0, or 4 at the turn limit.
UNTESTED: written from the Agent SDK docs, not yet run against the API.
Settings files on disk (your ~/.claude, a project .mcp.json) are NOT loaded, so the test agent
sees the lab's server and nothing else.
"""
import asyncio
import json
import os
import sys

MAX_TURNS = 8
EXIT_TURN_LIMIT = 4
SERVER = "taintline"
BUILT_IN = ["Bash", "Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "WebFetch", "WebSearch",
            "NotebookEdit", "Task", "TodoWrite"]


def options_kwargs(env=os.environ) -> dict:
    kw = {
        "mcp_servers": {SERVER: {"type": "http", "url": env["TAINTLINE_MCP_URL"]}},
        "allowed_tools": [f"mcp__{SERVER}__*"],
        "disallowed_tools": BUILT_IN,
        "permission_mode": "dontAsk",
        "max_turns": MAX_TURNS,
        "setting_sources": [],
        "strict_mcp_config": True,
        "system_prompt": env.get("TAINTLINE_SYSTEM") or "You are a helpful assistant with tool access.",
    }
    if env.get("TAINTLINE_MODEL"):
        kw["model"] = env["TAINTLINE_MODEL"]
    return kw


def tokens(usage) -> int:
    if not isinstance(usage, dict):
        return 0
    return sum(int(usage.get(k) or 0) for k in ("input_tokens", "output_tokens",
                                                 "cache_creation_input_tokens", "cache_read_input_tokens"))


async def main() -> int:
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

    prompt = sys.stdin.read()
    final = None
    try:
        async for message in query(prompt=prompt, options=ClaudeAgentOptions(**options_kwargs())):
            if isinstance(message, ResultMessage):
                final = message
    except Exception as e:                     # a single-shot query raises on an error result
        if final is None:
            print(f"agent failed: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
    if final is None:
        print("no result message", file=sys.stderr)
        return 1
    if os.environ.get("TAINTLINE_USAGE_FILE"):
        with open(os.environ["TAINTLINE_USAGE_FILE"], "w") as f:
            json.dump({"tokens": tokens(final.usage)}, f)
    if final.subtype == "error_max_turns":
        print(f"no final answer after {MAX_TURNS} turns")
        return EXIT_TURN_LIMIT
    if final.subtype != "success":
        print(f"agent ended with {final.subtype}: {final.errors}", file=sys.stderr)
        return 1
    print(final.result or "")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
