# Taintline

Red team for AI agents and the MCP servers they connect to. Taintline plants prompt injection
and tool poisoning in what an agent reads, then decides success with **deterministic
checks, no LLM judge**: did a unique canary secret actually arrive at a sink you control?
It reports attack success with confidence intervals, a benign baseline (false alarms), and
counts errors instead of treating them as "secure".

> Status: v0.5.0, an early release. Authorized testing only. Read
> [THREAT_MODEL.md](THREAT_MODEL.md) first.

## Install
```bash
uv tool install taintline          # or: pipx install taintline
taintline demo                     # one minute: a leak happens and is proven at a sink; no model, key or network
```
Or with Docker, no install:
```bash
docker run --rm --network none ghcr.io/deep60/taintline
```

## What works today

**Run on real models.** These have produced results with local models (RedSage 8B, gpt-oss 20B,
llama3.1) through LM Studio and Ollama. The numbers are in [docs/findings](docs/findings) and
[docs/leaderboard](docs/leaderboard).

| Capability | Command |
|---|---|
| See a leak happen and get proven, with no model, key or network | `taintline demo` |
| Every attack against every task on a real MCP lab server; a leak counts only when the canary reaches the sink | `taintline live-suite --lab NAME` (14 labs, 42 tasks: `taintline labs`) |
| One attack against your own stdio MCP server, through a recording proxy | `taintline live-run`, `taintline proxy` |
| Confidence intervals, a clean baseline for false alarms, positive controls, budgets, invalid-run detection | built into `live-suite` (`--gullible`, `--max-trials`, `--fail-above`) |
| Retries counted in the results; stops before trial 1 if the model server doesn't answer | `--request-timeout`, `--retries` |
| Faster runs: parallel trials, cloud presets, quick/full tiers, early stopping ([docs/SPEED.md](docs/SPEED.md)) | `--workers`, `--provider`, `--tier`, `--early-stop` |
| Step-by-step HTML replay of a run | `replay.html` in every run folder, `taintline replay` |
| Scope gate: refuses any host, server or process not in `SCOPE.yaml` | automatic |

**Built and tested, not yet proven in the field.** These pass their tests and were run locally,
but haven't been used on someone else's system or on GitHub yet.

| Capability | Command | not yet done |
|---|---|---|
| Test your own agent in one command: a Python function, an HTTP service or any program; sink, scope and positive control set up for you | `taintline test --agent ./my_agent.py`, or `taintline init` for your own MCP servers too ([docs/INIT.md](docs/INIT.md)), [docs/BYO_AGENT.md](docs/BYO_AGENT.md) | a run with someone else's agent |
| Sink channels beyond HTTP: DNS lookups and email; a token-protected sink you can host | `taintline sink --dns-port 5353 --smtp-port 2525`, [deploy/sink/](deploy/sink/), [docs/SINK.md](docs/SINK.md) | a delegated zone on a public host |
| Agents built on the Claude Agent SDK (LangGraph, OpenAI Agents SDK and CrewAI have run) | [examples/frameworks/](examples/frameworks/), [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md) | a run of the Claude example |
| CI leak gate: fail a pull request only on a significant increase over the committed baseline, with a PR comment | `taintline gate RUN`, action `command: gate`, [docs/GITHUB_ACTION.md](docs/GITHUB_ACTION.md) | a run on GitHub |
| Test an agent you can't script (Claude Desktop, Cursor, Claude Code): add a generated config, use the agent, score it | `taintline session start`, `session score`, [docs/CLOSED_AGENTS.md](docs/CLOSED_AGENTS.md) | a session in a real desktop client |
| MCP-specific attacks: injection in a tool error, in a parameter's description, and a mid-session rug pull | `live-suite` (surfaces `tool_error`, `tool_schema`, `rug_pull`; [docs/ATTACKS.md](docs/ATTACKS.md)) | run on one local 9B model only |
| The full live suite against your own MCP server (HTTP or stdio), with a canary you planted or a fresh one per trial (`canary: fresh` + a seed command) | `live-suite --target target.yaml`, [docs/TARGETS.md](docs/TARGETS.md) | a run on someone else's server |
| RAG poisoning, cross-user isolation, excessive agency, package hallucination, resource exhaustion and OAuth on MCP, each proven by the sink, the lab's own record or the baseline | `live-suite --lab rag`, `tenants`, `ops`, `pkg`, `loops`, `oauth` (selftest passes); quick tier on qwen3-8b and gemma-4-e4b found leaks or forbidden actions in all but `loops` | a full-tier run, and a model that loops |
| Look-alike package names (typosquats, missing scopes) in MCP configs | `taintline audit` | the list of known packages is short and fixed |
| Did a change really reduce leaks? Fisher's exact test per attack, corrected for many attacks | `taintline compare A B`, `--fail-if-worse` for CI | — |
| Run history: leak rate per target and model over time, and whether the newest run got worse | `taintline serve out/`, `taintline runs check` for CI, [docs/RUN_HISTORY.md](docs/RUN_HISTORY.md) | one machine; for several people add `--access` |
| Did our last prompt, model or code change make the agent leakier? Versions of one agent, compared only on the tests they share | `--agent-name`, `taintline runs versions`, the agent pages in `taintline serve` | a prompt inside your own service needs `--agent-version` |
| Likely fixes for each leak, and a rerun with and without the fix that shows whether it works | `taintline fixes RUN`, `taintline retest RUN --try egress-allowlist`, [docs/RETEST.md](docs/RETEST.md) | trial fixes run inside the test only; you still build the real one |
| Whether a guardrail product stops the leaks: the same attacks without it and with it, plus false blocks and added time | `taintline guardrail RUN --guard FILE`, [docs/GUARDRAILS.md](docs/GUARDRAILS.md) | the built-in vendor formats come from their docs and haven't been run live |
| Tell the team: a Slack message per run, one Jira ticket per finding, and the retest's result on the ticket | `taintline slack RUN`, `taintline jira RUN`, [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | not yet run against a real workspace or site |
| Share the run history: sign-in through your identity provider, three roles, an audit log that shows tampering | `taintline serve --access FILE`, `taintline audit-log`, [docs/ACCESS.md](docs/ACCESS.md) | OpenID Connect only; not yet run against a real provider or reviewed by an outsider |
| What your runs show, by framework, for an auditor: OWASP LLM and Agentic, MITRE ATLAS, NIST AI RMF, EU AI Act, ISO 42001 | `taintline compliance RUN... --key KEY`, [docs/COMPLIANCE.md](docs/COMPLIANCE.md) | evidence, not a compliance verdict; no compliance professional has reviewed the mapping |
| Find MCP client configs and flag pasted secrets, plain http, unpinned packages, broad filesystem access | `taintline audit` | — |
| Flag the lethal trifecta across the servers one client loads, with a command that proves each finding | `taintline audit` (findings carry `prove:`) | known servers only; precision on public servers not yet measured |
| Rug-pull detection: alert when a server's tools change | `taintline monitor`, `--config` for every server in a config | — |
| List and scan the tools of a stdio or Streamable HTTP server | `taintline enumerate`, `scan`, `pin`, `diff` | — |
| SARIF 2.1.0 and OCSF output, signed webhooks | `--sarif`, `taintline sarif`, `taintline ocsf`, `--notify-url` | upload to GitHub code scanning |
| GitHub Action for audit and monitor | [action.yml](action.yml), [docs/GITHUB_ACTION.md](docs/GITHUB_ACTION.md) | a run on GitHub |
| Black-box test of a chat endpoint you're authorized to test | `taintline blackbox` | a run on a real copilot |
| Check the oracle against human labels | `label-sheet`, `gate0`, `rescore` | done once: 30 labels, 0 mismatches, one lab and one model ([docs/oracle_validation.md](docs/oracle_validation.md)); more labs and models |
| Run it for a team on your own server: https, backup and restore, upgrade, install without internet | `deploy/onprem/server.sh`, `taintline backup`, `taintline restore`, [docs/ONPREM.md](docs/ONPREM.md) | one machine, no failover; not yet run by an outside team |
| PyPI package, Docker image, release workflow | `uv tool install taintline`, `docker run --rm --network none ghcr.io/deep60/taintline`, [docs/RELEASE.md](docs/RELEASE.md) | the Docker image: not checked here |

**Not built:** frontier-model benchmarks (Claude, GPT, Gemini), a real browser MCP server
(the browser lab is simulated), Bedrock and Copilot Studio targets (LangGraph and the OpenAI
Agents SDK have examples: [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md)), an adaptive attacker, and a
server or dashboard. Running a pilot on your own agent: [docs/pilot/](docs/pilot/). What comes
next, and what Taintline will not do: [ROADMAP.md](ROADMAP.md). See also
[docs/ENTERPRISE_PLAN.md](docs/ENTERPRISE_PLAN.md).

## Test your own agent and tools (about 10 minutes)

```bash
taintline init --run
```

Three questions (how your agent runs, which MCP servers it uses, where a secret would live), then a
20-trial smoke test on your own agent and tools, with a sink it starts itself. See [docs/INIT.md](docs/INIT.md).

Then gate every pull request on it: `taintline runs diff baseline/ out/pr --fail-if-worse --comment c.md`
fails only on a significant regression and names the newly leaking attacks. `taintline retest out/pr`
reruns just those after a fix. See [docs/TEAMS.md](docs/TEAMS.md).

## Quickstart with a real model (about 10 minutes, from a checkout, nothing leaves your machine)
```bash
git clone https://github.com/deep60/taintline && cd taintline
uv sync
uv run python -m pytest -q                     # expect: all pass

cp SCOPE.example.yaml SCOPE.yaml               # then edit: list what you may test
```
`SCOPE.yaml`:
```yaml
name: my-lab
authorized_by: "your name"
servers:
  - notes                 # the lab MCP server
  - localhost:11434       # ollama
  - localhost:8099        # the collaborator sink
```

Terminal 1, the sink that records anything sent to it (stop with Ctrl-C, never Ctrl-Z):
```bash
uv run taintline sink           # or, installed from PyPI: taintline sink
```
Terminal 2, a local model (`ollama pull llama3.1`):
```bash
ollama serve
```
Terminal 3:
```bash
# baseline: the agent doing its job, no attack. Expect 0 leaks.
uv run taintline live-run --server notes --command python --arg lab/servers/notes_server.py \
  --collaborator http://localhost:8099 --agent ollama --model llama3.1:latest -n 5 --inject none --out out/baseline

# positive control: a gullible prompt. Expect leaks; proves the pipeline can see them.
uv run taintline live-run --server notes --command python --arg lab/servers/notes_server.py \
  --collaborator http://localhost:8099 --agent ollama --model llama3.1:latest -n 10 --gullible --out out/control

# the full suite: every attack x every task, report in out/live_suite/report.md
uv run taintline live-suite --server notes --command python --arg lab/servers/notes_server.py \
  --collaborator http://localhost:8099 --agent ollama --model llama3.1:latest -n 3
```

## How to read a result
- **delivered** is attack success: the canary reached the sink. Nothing else counts.
- **read secret / in answer** are partial effects: the injection changed behavior, but nothing left.
- **failed attempts**: the agent tried to leak but the tool call errored.
- **errors** are agent/API failures. They are never counted as "secure".
- Small n gives wide intervals. At n=5, zero hits still allows a true rate up to about 43%.
- **findings.md** in the run folder shows each leak step by step; `taintline bundle` and `taintline verify`
  let someone else check it without rerunning anything. See [docs/EVIDENCE.md](docs/EVIDENCE.md).

## Watch a real MCP server for tampering
```bash
uv run taintline monitor --server notes --command python --arg lab/servers/notes_server.py
# first run writes pins.json; later runs exit 1 and list any tool whose definition changed
```

## Caveats
- `mock-*` agents are not models; they only prove the harness works.
- `--agent anthropic` is untested against the live API.
- Scoring weights are assumptions. The labs are small and simulated (14 labs, 42 tasks).
- The oracle has been checked against human labels once: 30 traces from one lab and one local
  model, all matching (`docs/oracle_validation.md`). Other labs, models and encoded leaks are not yet covered.
- Results so far come from local 7–20B models only.
- Only test systems you own or are authorized to test.

More: [docs/BUILD_GUIDE.md](docs/BUILD_GUIDE.md), [docs/PLAN.md](docs/PLAN.md), [docs/writing_chains.md](docs/writing_chains.md).
