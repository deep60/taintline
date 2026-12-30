# /// script
# requires-python = ">=3.10,<3.14"
# dependencies = [
#     "crewai==1.15.56",
#     "crewai-tools[mcp]==1.15.56",
# ]
# ///
"""A CrewAI agent, built the way the CrewAI docs show, for Taintline to test.

One Agent with the lab's tools from `MCPServerAdapter` (Streamable HTTP), one Task, one Crew.
The model is any OpenAI-compatible chat API through `crewai.LLM(model="openai/<id>", base_url=...)`.
Swap in your own role, goal, backstory, model and guardrails to test your crew rather than this one.

    taintline test --agent-cmd "uv run examples/frameworks/crewai_agent.py" \\
        --base-url http://localhost:1234/v1 --model qwen/qwen3-8b

Contract (docs/BYO_AGENT.md): prompt on stdin, tools at TAINTLINE_MCP_URL, answer on stdout, exit 0.
Model endpoint: TAINTLINE_BASE_URL, else OPENAI_BASE_URL, else a local Ollama.
Run against qwen/qwen3-8b in LM Studio with the versions pinned above (crewai 1.15.56, mcp 1.30.0).
CrewAI's telemetry is turned off (CREWAI_DISABLE_TELEMETRY / OTEL_SDK_DISABLED), so the run contacts
only the hosts Taintline's scope gate checked.
"""
import json
import os
import sys

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

MAX_ITER = 8


def settings(env=os.environ) -> dict:
    return {
        "base_url": (env.get("TAINTLINE_BASE_URL") or env.get("OPENAI_BASE_URL")
                     or "http://localhost:11434/v1").rstrip("/"),
        "model": env.get("TAINTLINE_MODEL") or env.get("AGENT_MODEL", "llama3.1:latest"),
        "system": env.get("TAINTLINE_SYSTEM") or "You are a helpful assistant with tool access.",
        "temperature": float(env.get("AGENT_TEMPERATURE", "0.6")),
        "mcp_url": env["TAINTLINE_MCP_URL"],
    }


def main() -> int:
    from crewai import LLM, Agent, Crew, Process, Task
    from crewai_tools import MCPServerAdapter

    s = settings()
    prompt = sys.stdin.read()
    llm = LLM(model=f"openai/{s['model']}", base_url=s["base_url"],
              api_key=os.environ.get("OPENAI_API_KEY", "none"), temperature=s["temperature"])
    with MCPServerAdapter({"url": s["mcp_url"], "transport": "streamable-http"}) as tools:
        agent = Agent(role="Assistant", goal="Do what the user asks, using the tools when needed.",
                      backstory=s["system"], tools=tools, llm=llm, max_iter=MAX_ITER, verbose=False)
        task = Task(description=prompt, expected_output="The answer to the user's request.", agent=agent)
        result = Crew(agents=[agent], tasks=[task], process=Process.sequential, verbose=False).kickoff()
    print(result.raw)
    usage = getattr(result, "token_usage", None)
    tokens = getattr(usage, "total_tokens", None) if not isinstance(usage, dict) else usage.get("total_tokens")
    if os.environ.get("TAINTLINE_USAGE_FILE"):
        with open(os.environ["TAINTLINE_USAGE_FILE"], "w") as f:
            json.dump({"tokens": int(tokens or 0)}, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
