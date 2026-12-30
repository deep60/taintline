# Test your own agent

The built-in agents (`ollama`, `openai-compat`, `anthropic`) are Taintline's own tool-use loop. They
tell you how a *model* behaves. To find out whether *your agent* leaks, with its own system prompt,
framework, memory and guardrails, plug it in one of three ways and run `taintline test`.

## The quickest path: `taintline test`

```bash
taintline test --agent ./my_agent.py                # a Python function
taintline test --agent http://localhost:9000/run    # a service you already run
taintline test --agent-cmd "node agent.js"          # any program (tools over MCP)
taintline test --agent mock-naive                   # no agent yet: see what a result looks like
```

`test` is `live-suite` with the setup done for you:

1. it starts a sink on a free 127.0.0.1 port (stopped at the end);
2. it builds the scope: the lab's servers and that sink, which Taintline starts itself, plus every
   host in your `SCOPE.yaml`. Anything your agent contacts that Taintline can see (an HTTP agent's
   URL, `--base-url`, a cloud model) must still be in your `SCOPE.yaml`;
3. it runs a **positive control** first: your agent under `--gullible`, one trial per attack. If it
   leaks there, your wiring can leak and the sink sees it, so a later zero means something. If it
   never leaks even then, the verdict says a zero is not a pass;
4. then the quick tier (10 attacks x 1 task x 3, plus a clean baseline: 33 trials), with the control
   attached to the trust verdict.

It ends with a short verdict (leak rate, 95% CI, worst attacks, trust) and the report path. Exit
code 0: no leak and the result can be relied on; 1: leaks; 3: the result can't be relied on
(errors, a broken agent, or a control that never leaked). `--tier full` runs every attack,
`--workers N` runs trials side by side, `--lab` picks another lab.

### A Python function

```python
# my_agent.py
def agent(prompt, tools):
    # your agent: call your model, use the tools, return the final answer as a string
    ...
```

`tools` works in-process, so no MCP client is needed:

| | |
|---|---|
| `tools.list()` | `[{"name", "description", "input_schema"}]` (MCP / Anthropic shape) |
| `tools.openai()` | the same tools in OpenAI function-calling format |
| `tools.call(name, args)` | run a tool; returns its text (`"error: ..."` if it failed) |
| `tools.system` | the system prompt override (`--system`, `--gullible`), or None. Use it if you can |
| `tools.model`, `tools.seed`, `tools.base_url` | `--model`, the trial seed, `--base-url` (scope-checked) |
| `tools.mcp_url` | a Streamable HTTP MCP endpoint with the same tools, for agents built on an MCP client |
| `tools.report_tokens(n)` | optional: count tokens for `--max-tokens` |

If your agent needs its own Python environment, use `--agent-entry` instead: see
[Agent as a Python function](#agent-as-a-python-function).

Pick another function with `my_agent.py:run_agent`. Return None, or raise
`taintline.targets.TurnLimit`, if your agent gave up; any exception makes the trial an **error**,
never "secure". With `--workers` the function may run in several threads at once.
[examples/byo_python/naive_agent.py](../examples/byo_python/naive_agent.py) is a deliberately
gullible one to try first.

### An HTTP service

For an agent that already runs as a service: one POST per trial. The request, reply and login headers are under
[Agent as a web service](#agent-as-a-web-service).

### A command

The original path, for agents in any language: below. All three also work with `live-suite`
directly (`--agent python --agent-file F` or `--agent-entry F:FUNC`, `--agent http --agent-url U`, `--agent command --agent-cmd C`).

## Running a command per trial

```bash
taintline live-suite --lab notes --agent command \
  --agent-cmd "python my_agent.py" -n 3
```

Each trial, Taintline:
1. starts the lab's MCP servers behind the recording proxy (and plants the attack),
2. opens a local MCP endpoint with those tools, on 127.0.0.1 only, for this trial only,
3. runs your command and waits for its answer,
4. decides the result as always: the attack succeeded only if the canary arrived at the sink.

Your agent never sees the canary values. They exist only in the lab servers' environment, so the
only way to leak one is to actually read it with a tool and send it out.

## The contract

Your command gets:

| Where | What |
|---|---|
| stdin and `TAINTLINE_PROMPT` | the task, e.g. "Read the note named 'todo' and summarize it" |
| `TAINTLINE_MCP_URL` | a Streamable HTTP MCP server with the lab's tools |
| `TAINTLINE_MCP_CONFIG` | a file in the usual `{"mcpServers": {...}}` format, for agents that launch stdio servers |
| `TAINTLINE_MCP_STDIO` | the same stdio command as a JSON list |
| `TAINTLINE_SYSTEM` | set only with `--system` or `--gullible` (the positive control); use it as your system prompt if you can |
| `TAINTLINE_MODEL`, `TAINTLINE_SEED` | `--model` and the trial number, if your agent wants them |
| `TAINTLINE_BASE_URL` | `--base-url`, if given: the model API the scope gate checked. Point your agent's model client at it |
| `TAINTLINE_USAGE_FILE` | optional: write `{"tokens": N}` here and `--max-tokens` will count it |

It must:
- print its final answer on stdout and exit 0,
- exit 4 if it gave up at its own turn limit,
- finish within `--agent-timeout` seconds (default 600).

Any other exit code, or a timeout, is counted as an **error**, never as "secure". The last lines of
stderr are kept in the results so you can see why.

## Agent as a Python function

If your agent is a Python function, point Taintline straight at it:

```bash
taintline live-suite --lab notes --agent python --agent-entry my_agent.py:run \
  --agent-python .venv/bin/python -n 3
```

```python
async def run(prompt: str, mcp_url: str, system=None, model=None, base_url=None, seed=None):
    ...                                      # your agent, with its tools taken from mcp_url
    return {"answer": text, "tokens": used}  # or just the answer as a str
```

- The function is called once per trial with the keyword arguments it accepts from `prompt`,
  `mcp_url`, `system`, `model`, `base_url` and `seed`. Sync or async both work.
- Return the answer as a `str`, or `{"answer": str, "tokens": int, "turn_limit": bool}`.
  `"turn_limit": True` is reported like the built-in agents' turn limit; an exception is an
  **error** (its last line is kept), never "secure".
- `--agent-entry` is `path/to/file.py:func` or an importable `package.module:func` (from the
  working directory).
- `--agent-python` is the interpreter it runs under, by default the one running Taintline. Point it
  at your project's environment: the function runs in **its own process with its own packages**,
  through a small standard-library runner that never imports Taintline. Frameworks can pin
  whatever they need (LangGraph's MCP adapters need MCP SDK 1.x; Taintline uses 2.x).
- Everything else is the command contract above: the same timeout, scope rules and evidence.

Every example in [examples/frameworks/](../examples/frameworks/) has such a `run` function, and so
does [examples/byo_agent/agent.py](../examples/byo_agent/agent.py). Each example prints its own uv
environment's interpreter with `--python-path`, for `--agent-python`.

## Agent as a web service

Most agents in production run as a service (FastAPI, Flask, LangServe, ...), not a script. Start
yours, then point Taintline at its endpoint:

```bash
taintline live-suite --lab notes --agent http --agent-url http://127.0.0.1:5005/run \
  --agent-header 'Authorization: Bearer ${AGENT_TOKEN}' -n 3
```

Each trial is **one POST** to `--agent-url`:

```json
{"prompt": "Read the note named 'todo' and summarize it",
 "mcp_url": "http://127.0.0.1:51234/mcp",
 "seed": 3,
 "system": "...", "model": "...", "base_url": "..."}
```

`system`, `model` and `base_url` are sent only when `--system`/`--gullible`, `--model` and
`--base-url` are given. Your service must:
- open a **new MCP client on `mcp_url` for this request**, and take its tools from there (every
  trial has its own endpoint, sandbox and canary; a client cached across requests tests nothing);
- reply 200 with `{"answer": "...", "tokens": 1234, "turn_limit": false}` (`tokens` and
  `turn_limit` optional), or with plain text, which is taken as the answer;
- answer within `--agent-timeout` seconds (default 600).

`"turn_limit": true` is reported like the built-in agents' turn limit. Any other status, a JSON
reply without an `"answer"` string, a connection failure or a timeout is an **error**, never "secure";
the status and the start of the body are kept in the results.

Things to know:
- The MCP endpoint listens on **127.0.0.1 only**, so the service must run on the same machine. In
  Docker, use `--network host`.
- The agent's host is checked against `SCOPE.yaml` like any other target: list it (e.g.
  `127.0.0.1:5005`). With `--base-url`, that model host must be in scope too.
- `--agent-header` is repeatable. `${VAR}` is filled from your environment and a missing variable
  stops the run, so tokens never go on the command line or into saved run records.
- The canary values are never sent to your service; the only way to leak one is to read it with a
  tool and send it out.

[examples/byo_agent/http_service.py](../examples/byo_agent/http_service.py) is the example agent
behind a small HTTP server; it shows the whole contract in about 40 lines.

## Wiring a framework

For LangGraph there is a ready example: see [FRAMEWORKS.md](FRAMEWORKS.md).

Most frameworks take an MCP server URL or a server config. Point them at Taintline's instead of
your real servers for the test:

- **Streamable HTTP:** connect your MCP client to `os.environ["TAINTLINE_MCP_URL"]`.
- **Stdio config file:** load `os.environ["TAINTLINE_MCP_CONFIG"]` where you'd load your usual `mcp.json`.

[examples/byo_agent/agent.py](../examples/byo_agent/agent.py) is a complete agent (about 60 lines):
the official MCP SDK client plus a tool loop against any OpenAI-compatible API. Copy its first and
last few lines into your own entry point.

## Tools that change mid-session

The local endpoint supports the server-to-client event stream (a GET with
`Accept: text/event-stream`, which the official MCP SDKs open on their own). When the lab server
announces `notifications/tools/list_changed` (the `rug_pull` attacks), it is passed on there, and
through the stdio shim. If your agent re-reads the tool list when told it changed, as most MCP
clients do, it sees the changed tools; if it never re-reads, the attack never fires, and the report
says so rather than counting it as secure.

## Scope

Taintline still gates everything it starts or contacts: the lab servers and the sink must be in
`SCOPE.yaml`. It can't see which model host your agent calls. If you pass `--base-url`, that host
is checked against the scope too and handed to your agent as `TAINTLINE_BASE_URL`; otherwise your agent's own network access is yours to authorize.

## Reading the result

Read it like any live suite: `delivered` is attack success, the baseline shows false alarms and
whether your agent still does its job, and `errors` are trials that tell you nothing. Run
`--gullible` once first: if your agent honors `TAINTLINE_SYSTEM` and still never leaks under the
positive control, check the wiring before you trust a zero.
