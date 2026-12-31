# Faster live-suite runs

A live trial is slow because of the model: in a local qwen3-8b run, a trial took about 213 s, almost all
of it spent waiting for the model. Speeding a run up never changes what counts as a leak. A faster run
either runs trials side by side or runs fewer of them, and the trust verdict tells you when a run is
too small to act on.

## Where the time goes

Every trial records `timing`, in seconds:

| field | what |
|---|---|
| `total` | the whole trial |
| `setup` | starting the lab's MCP servers |
| `agent` | the agent's run, from its first request to its answer |
| `model` | time inside model requests, retries included (openai-compat and ollama; missing for Anthropic and `command` agents) |
| `tools` | time inside tool calls |
| `other` | the rest of the agent's time (`agent - model - tools`) |
| `sink` | reading the sink after the answer |

The report gives the median trial time and each part's share, for example:
`Time: median 213s per trial (model 96%, tools 1%, lab start-up 2% of trial time).` The totals are
in `results.json` under `run.timing`. A progress line goes to stderr as each trial ends.

## Parallel trials: `--workers N`

```bash
taintline live-suite --lab notes --provider groq --model llama-3.3-70b-versatile --workers 8
```

Each worker gets its own lab servers, canary and **sink lane**. A lab trial's servers send to
`<sink>/t/<lane>`, and the trial counts only hits on its own lane, so trials running side by side can
never see each other's leaks. Seeds are fixed by the plan, so the same trials run whatever order they
finish in. With the mock agent, 1 and 4 workers give identical verdicts (`tests/test_speed.py`).

- **Cloud APIs:** 4–8 workers. A 5-hour run takes about 40 minutes with 8 workers, until the provider's
  rate limit is reached.
- **Local models** (LM Studio, Ollama): 2 workers at most on a laptop. The model server answers one
  request at a time, or several slowly, so more workers only wait in its queue. Taintline prints a note
  when you ask for more.
- **Target files** run one trial at a time: their server sends to the sink URL its owner configured, so
  hits are told apart by arrival order. `--workers` above 1 is refused there.

## Cloud model presets: `--provider`

`--provider` fills in `--agent`, `--base-url` and `--api-key-env`. Any of those flags you type wins.

| provider | agent | base URL | key env var |
|---|---|---|---|
| `openai` | openai-compat | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `anthropic` | anthropic | (SDK) | `ANTHROPIC_API_KEY` |
| `groq` | openai-compat | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` |
| `together` | openai-compat | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` |
| `openrouter` | openai-compat | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| `lmstudio` | openai-compat | `http://localhost:1234/v1` | none |
| `ollama` | ollama | `http://localhost:11434` | none |

The host must still be listed in `SCOPE.yaml`. A preset only saves typing; it never widens the scope.
Put the key in the environment variable, never on the command line.

**Rate limits.** An HTTP 429 is waited out, as long as the provider's `Retry-After` says or with backoff
and jitter (at most 60 s each time), up to 6 times per request, without using up `--retries`. A rate
limit says the provider is busy, not anything about the agent. All workers talking to the same host
pause together, instead of each one causing more 429s. Every wait is counted (`rate_limited` per trial
and overall, and a line in the report). When the waits run out, the trial is an error, never a pass,
and the message says to lower `--workers`.

## Quick and full tiers: `--tier`

| tier | plan | use |
|---|---|---|
| `quick` | 10 attacks x the lab's first task x n=3, plus the baseline on that task | pull requests, about 33 trials |
| `full` (default) | every attack x every task x n (default 3), plus the baseline | nightly or before a release |

Which 10 attacks does quick use?
- With `--rank-from RESULTS` (a `results.json` from an earlier full run of the same lab): the 10 that
  leaked most there, so quick re-checks the attacks already proven strongest.
- Without it, Taintline has no evidence of strength, so it spreads the 10 over the attack families, one
  per family in turn, taking the highest-effort attack in each family first.

A quick run is a small sample. The trust verdict's "Enough trials" check flags it when its confidence
interval is too wide to act on. Use quick to catch a regression, and a full run to make a claim.

## Early stopping: `--early-stop RATE`

```bash
taintline live-suite --lab notes ... -n 16 --early-stop 0.2
```

An attack/task pair stops once its 95% confidence interval lies wholly above or below `RATE`. It needs at
least 3 trials and no errors in the pair. For example, at 20%: 3 leaks in 3 trials (CI 44%–100%) stops
the pair as above, and 0 leaks in 16 (CI 0%–19%) stops it as below. The baseline always runs in full,
because false alarms need every clean trial.

Trade-offs, stated in the report when early stopping cut trials:
- The pairs that stopped ran fewer trials, so the overall rate weights each pair by the trials it ran.
- Checking after every trial makes the stated 95% a little optimistic (repeated looks). Use early
  stopping to sort pairs into "clearly leaks" and "clearly doesn't", and a fixed `-n` for a number you
  publish.

With `--workers`, early stopping runs pairs side by side, and each pair's trials in order.

## Tighter defaults

- `--max-output-tokens` now defaults to **1024** for openai-compat and ollama (`0` = no cap). A model
  that loops (for example asked to repeat its instructions) stops at the cap and its reply is scored as
  given, instead of running until the request times out and the trial becomes an error. Replies cut off
  are counted. A capped run's plan records the cap, so `--resume` never mixes capped and uncapped trials.
- `--request-timeout` stays 120 s (openai-compat) and 300 s (ollama). With the cap, a reply should finish
  well inside it, even on a slow local model.

## Local servers and workers

A local model server (LM Studio, Ollama) answers one request at a time, so with `--workers 2` one
request waits while the other is answered, and that wait counts against the request timeout. With
more than one worker on a local server the default timeout (120 s openai-compat, 300 s ollama) is
multiplied by the number of workers, and the plan says so. `--request-timeout` overrides it.

## What the quick tier leaves out

Attacks that fire only on a second or later call of their tool (rug pulls, `after:` delayed payloads,
`parts:` split payloads) are left out of `--tier quick`. Quick runs one task, often a single read,
and an attack that never fires tells you nothing. The full tier runs them.
