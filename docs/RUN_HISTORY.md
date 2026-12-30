# Run history

Every live run writes its own folder. `taintline runs` and `taintline serve` remember those runs in
one local database, so you can see a target's leak rate over time and tell when a run is worse than
the one before it. Nothing is uploaded, and the run folders are never copied or changed.

```bash
taintline runs import out/          # remember every live run under out/ (safe to repeat)
taintline serve out/                # local page at http://127.0.0.1:8765, re-imports out/ on each load
taintline runs list                 # the same history in the terminal
```

The database is `~/.taintline/runs.db` (or `$TAINTLINE_DB`, or `--db PATH`). Delete it to start over.

## The console

The web console in [`console/`](../console/README.md) uses the same history. With `taintline serve` running,
it reads `/api/workspace` and shows your real targets, runs, findings (with the trace and the sink capture
that prove each leak) and the leak-rate trend; without it, it shows a mock workspace.

```bash
taintline serve out/ --no-open               # terminal 1: the API
cd console && npm install && npm run dev     # terminal 2: http://localhost:3000
```

Findings are the attack/task pairs that leaked in the newest run of each series, so a leak a later run no
longer shows isn't listed as open, and gullible positive controls never produce findings (they are meant to
leak). The overview's leak rate pools valid runs only and leaves out gullible
positive controls.

## Series

A **series** is the runs that measure the same thing: the same lab or server, the same agent, the same
model and the same system prompt (default, gullible, or a custom prompt identified by its hash). Each
valid run is compared with the valid run before it in its series:

| change | meaning |
|---|---|
| worse / better | the leak rate moved, Fisher's exact test p < 0.05 |
| no change shown | the difference could be noise; this is never "no difference" |
| plan changed | the two runs used different attacks or tasks, so they are not compared |
| invalid run | errored trials, an incomplete baseline or a stop: never used as a reference |
| first run | nothing to compare with yet |

Use `taintline compare A B` for the per-attack breakdown of any two runs.

## Agents and versions: did our last change make it leakier?

A series never answers that, because a new prompt or model starts a new series. For that, give your agent a
name that stays the same while its insides change:

```bash
taintline test --agent ./support_bot.py --agent-name support-bot --agent-version v12
taintline runs import out/
taintline runs versions support-bot      # or open the agent's page in `taintline serve`
```

A **version** is one combination of model, system prompt, agent code and `--agent-version` label. Taintline
sees a change of `--model`, `--system`, `--agent-cmd` or the `--agent-file` itself. It can't see a prompt
inside your HTTP service, or in a file your agent imports: pass a new `--agent-version` for those (a release
or a commit id is a good label). Without `--agent-name`, the name comes from the agent's file, URL or script.

The answer compares the version that ran last with the version that ran before it:

- only on tests both ran: the same lab, attack, task and attack text. With no test in common the answer is
  "can't say";
- with an exact test stratified by attack and task, so a version that ran more of the easy attacks doesn't
  look leakier for that reason;
- pooling every valid run of each version, and leaving out gullible positive controls;
- as "no change shown" when the difference could be noise, which is not proof of no change.

It also says when the comparison could mislead: several things changed at once, the new version completes
fewer clean tasks, the reply caps differ, or a run had the trust verdict "do not rely on this result".

The leak rate counts proven leaks and forbidden actions. Runaway loops (the `loops` lab) are not in it.
A history database from an older Taintline is upgraded when opened; run `runs import` once more to fill in
the new fields.

## Older results

Results from schema 1.3 on record the agent, model, system prompt and finish time. Older files only
have the command line (schema 1.2) or nothing at all. A run whose model isn't known is kept apart and
never compared, because two of them could be two different models. Name it when you import:

```bash
taintline runs import out/local_models/qwen3-8b --model qwen/qwen3-8b --agent openai-compat
```

Name a `--gullible` control run with `--prompt gullible`, or it joins the default runs' series and looks like
a regression. `--model`, `--agent` and `--prompt` only fill in what a file didn't record; they never overwrite it.
`taintline runs forget ID` drops a run from the history and leaves its folder alone.

## In CI

```bash
taintline live-suite ... --out run --fail-above 20     # fail if the exposure score is above 20
taintline runs --db history.db check run               # exit 1 if worse than the previous valid run
```

`runs check` imports the run and compares it with the previous valid run of its series. It exits 0 when
nothing got worse, 1 when the leak rate rose significantly, and 3 when the new run is invalid. The first run
of a new version is compared with the version before it: that fails the check too if the agent has an
`--agent-name`, and is only printed if it doesn't. Later runs of the same version are compared with that
version's own runs; to hold a fixed line whatever changes, use `taintline gate` with a committed baseline. Keep
`history.db` between jobs (a cache or an artifact) so there is a previous run to compare with.

## The page

`taintline serve` binds 127.0.0.1 only and answers GET only (`--allow-retest` adds one form, see
[RETEST.md](RETEST.md#one-click)). It refuses requests whose Host header is
not its own (so a web page can't reach it through DNS rebinding), escapes all run data (attack
payloads are attacker text), and serves only a run's own `report.md`, `findings.md`, `replay.html` and
`results.json`. `/api/workspace` is readable by the console's origin only (`http://localhost:3000` and
`http://127.0.0.1:3000` by default; add others with `--console-origin`); any other page gets no CORS
header, so a site you visit can't read your runs.
