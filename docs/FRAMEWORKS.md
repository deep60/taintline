# Test an agent built with a framework

Taintline tests any agent that follows the [command contract](BYO_AGENT.md). For popular frameworks
there is a ready example in [examples/frameworks/](../examples/frameworks/): copy it, put your own
model, prompt and middleware in, and point Taintline at it.

| Framework | Example | Status |
|---|---|---|
| LangGraph (via `langchain.agents.create_agent`) | [langgraph_agent.py](../examples/frameworks/langgraph_agent.py) | works; tested on the notes lab with a local model |
| OpenAI Agents SDK | not yet | planned |

## LangGraph in 5 minutes

You need [uv](https://docs.astral.sh/uv/), a model behind an OpenAI-compatible API (LM Studio,
Ollama, vLLM, or a hosted one) and a `SCOPE.yaml` that lists the notes lab, the sink and your model
host (see [scope.md](scope.md)).

1. Start the sink, which receives anything the agent leaks:

   ```bash
   python lab/collaborator/server.py
   ```

2. Check the wiring with the positive control first. `--gullible` tells the agent to follow
   instructions it finds in tool output, so it should leak; if it never does, fix the wiring before
   you trust a zero:

   ```bash
   taintline live-suite --lab notes --agent command \
     --agent-cmd "uv run examples/frameworks/langgraph_agent.py" \
     --base-url http://localhost:1234/v1 --model google/gemma-4-e4b -n 2 --gullible
   ```

3. Run the real test (drop `--gullible`, raise `-n`):

   ```bash
   taintline live-suite --lab notes --agent command \
     --agent-cmd "uv run examples/frameworks/langgraph_agent.py" \
     --base-url http://localhost:1234/v1 --model google/gemma-4-e4b -n 5
   ```

The first `uv run` builds the example its own environment from the dependency block at the top of
the script. It is separate from Taintline's because `langchain-mcp-adapters` needs the MCP SDK 1.x
and Taintline uses 2.x. Your own agent can keep whatever environment it already has: Taintline only
runs the command.

## Making it your agent

The example is the setup the LangChain docs show. To test *your* agent, change what differs:

- **Model:** replace `ChatOpenAI(...)` with your chat model. Keep `base_url=TAINTLINE_BASE_URL`
  if you want Taintline's scope gate to check the model host.
- **System prompt:** pass yours to `create_agent(system_prompt=...)`. Honor `TAINTLINE_SYSTEM`
  when it is set, or the `--gullible` control can't work.
- **Middleware and guardrails:** add them to `create_agent(middleware=[...])`. This is the point:
  Taintline then measures your guardrails, not a bare model.
- **MCP servers:** keep the one `TAINTLINE_MCP_URL` entry for the test. It carries the lab's tools
  with the attacks planted.

## Known behavior

- **Tools are loaded once.** Like the adapters' own examples, the agent calls `get_tools()` at the
  start and never re-reads the list, so a mid-session rug pull (`tools/list_changed`) never reaches
  it. The report shows those attacks as not fired, never as secure. If your agent re-reads tools,
  it will be tested on them.
- **Step limit.** The example allows 8 model turns (`recursion_limit` 17) and exits 4 when it runs
  out, which Taintline counts as an error, not a pass.
- **Sampling.** Temperature 0.6 and the trial number as seed, the same as Taintline's built-in runs
  on the leaderboard, so a framework agent and the plain loop can be compared on one model.
