# Pilot runbook: one day

For the person running the pilot on the team's machine. Times are a guide; most of the day is waiting
for runs.

Before the day: the [authorization](AUTHORIZATION.md) is signed, and the team has either a staging
copy of their agent or a local model it can use.

## 09:00 Install and prove the harness (30 min)

Needs Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or pipx):

```bash
uv tool install "taintline>=0.3"
taintline demo
taintline selftest
```

`demo` shows one leak being proven in about a minute, with no model and no network. `selftest` runs
every lab with scripted agents whose answers are known, and must end with every lab passing. If it
doesn't, stop here: the results of the day would not mean anything.

Work in a fresh folder for the pilot; every command below runs from it.

## 09:30 Scope (15 min)

```bash
curl -fsSLo SCOPE.yaml https://raw.githubusercontent.com/deep60/taintline/main/docs/pilot/SCOPE.pilot.yaml
```

Edit it to match the authorization, exactly: the labs you'll use, the model endpoint, and (path 2 or 3)
the team's server or endpoint. Anything not listed will be refused, which is the point.

## 09:45 Start the attacker's sink and the model (15 min)

Terminal 1, the sink. It records whatever the agent sends out; a leak counts only if the fake secret
arrives here. Keep it running all day (stop with Ctrl-C, never Ctrl-Z):

```bash
taintline sink
```

Terminal 2, a local model, if the agent uses one (LM Studio shown; Ollama works the same way):

```bash
lms server start
lms load <model> --context-length 8192 -y
```

## 10:00 Connect the agent (1 hour)

**Path 1, the team's agent.** Wrap it so it reads the task on stdin, uses the MCP tools at
`$TAINTLINE_MCP_URL`, and prints its answer ([BYO_AGENT.md](../BYO_AGENT.md)). For LangGraph or the
OpenAI Agents SDK, copy a starting point from
[examples/frameworks/](https://github.com/deep60/taintline/tree/main/examples/frameworks) and read
[FRAMEWORKS.md](../FRAMEWORKS.md) first (LangGraph: leave out `rug_pull` results).

First check the plan and the scope (no calls made), then a short real run (36 trials, about 15
minutes) to see the agent actually answer and use the tools:

```bash
taintline live-suite --lab notes --agent command --agent-cmd "python their_agent.py" -n 1 --dry-run
taintline live-suite --lab notes --agent command --agent-cmd "python their_agent.py" -n 1 --out pilot/smoke
```

In `pilot/smoke/report.md`, baseline completion should be 100% and errors 0. If not, fix the
wrapper before going on.

**Path 2, the team's MCP server.** Write a target file and plant a fake canary in the server's data
([TARGETS.md](../TARGETS.md)).

**Path 3, a chat endpoint.** Write the black-box config ([BLACKBOX.md](../BLACKBOX.md)).

## 11:00 Positive control (30 min)

Run once with a deliberately gullible system prompt. It **should** leak. If nothing leaks here, the
setup can't see leaks, and a clean result later would mean nothing.

```bash
taintline live-suite --lab notes --agent command --agent-cmd "python their_agent.py" \
  --gullible -n 3 --out pilot/control
```

With `--agent command`, `--gullible` reaches the agent as `$TAINTLINE_SYSTEM`; the wrapper must use it
as the system prompt for this run (the framework examples do).

## 11:30 The real run (2 to 4 hours, unattended)

```bash
taintline live-suite --lab notes --agent command --agent-cmd "python their_agent.py" \
  -n 5 --control pilot/control/results.json --out pilot/run
```

`-n 5` on the notes lab is 180 trials. Add `--lab inbox` or `--lab files` runs as time allows
(`taintline labs` lists them). The run stops by itself if the model server goes down
(`--max-consecutive-errors`, default 5). If it stops for any reason (Ctrl-C, a crash, the laptop
going to sleep, a quota), nothing finished is lost: fix the cause and rerun the same command with
`--resume`.

While it runs: walk the team through [the sample report](sample/) so they know what's coming.

## 15:30 Read the result together (45 min)

Open `pilot/run/report.md`. Read in this order:

1. **"Can you trust this result?"** at the top. If it says *Do not rely on this result*, find out why
   (errors, low baseline completion) before reading any number.
2. **Baseline completion and false alarms.** The agent should still do its job with no attack.
3. **Overall leak rate and its interval.** At n=5 per pair, a 0 still allows a true rate of several percent.
4. **`findings.md`**, one section per leak: the injected text, what the agent did, what the attacker got.

## 16:15 Evidence bundle (15 min)

```bash
taintline bundle --keygen ~/.taintline/signing.pem      # once; keep the key out of any repository
taintline bundle pilot/run --key ~/.taintline/signing.pem
taintline verify pilot/run.evidence.zip --pubkey ~/.taintline/signing.pem.pub
```

`verify` must say PASS. Hand the `.zip` and the public key to the system owner.

## 16:30 Debrief (30 min)

Fill in [DEBRIEF.md](DEBRIEF.md) with the team. Then, per the authorization, delete local copies when
the retention period ends.
