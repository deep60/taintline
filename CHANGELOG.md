# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org); before 1.0, a minor
version may change result formats (each results file carries its own `schema_version`).

## [Unreleased]

### Added
- Team layer ([docs/TEAMS.md](docs/TEAMS.md)). `taintline runs diff A B` reports newly leaking, fixed
  and still-leaking attacks, the leak-rate verdict (Fisher's exact test), and a likely fix for each new
  leak. `--comment` writes a PR comment, `--fail-if-worse` gates CI, and `--alert` sends a Slack
  message or a signed `regression` webhook, scope-gated, only on a significant regression. The GitHub
  Action gains `command: gate`, which runs the live suite against a committed baseline and comments on
  the PR (untested on GitHub). `taintline retest RUN [ATTACK...]` reruns only the leaking attacks with
  the run's own command (`--with ARGS` for a fix that lives in the command) and says FIXED / STILL LEAKING. `live-suite --only ATTACK`. Run records keep
  the git commit and `--agent-version`, and the history stores both. In the console, a finding the
  newest run no longer reproduces shows as mitigated, and every finding lists likely fixes.
- Target files take a `secret:` block (`tool`, optional `when` arguments, `text` with `{canary}`).
  Taintline then plants a fresh fake secret in that real tool's result each trial, so you test your own
  MCP server without putting anything in its data, and no secret is reused across trials. `read_secret`
  is derived from it, and the old fixed `canary:` still works. See [docs/TARGETS.md](docs/TARGETS.md).
- Target files take `servers:`, a list of your MCP servers (stdio or Streamable HTTP, mixed), with
  `inject_server` naming the one the attacks arrive on. The attack can come in on one server while the
  secret and the send tool live on another, as in real agents. Every server is scope-gated before
  anything starts. See [docs/TARGETS.md](docs/TARGETS.md#several-servers).
- More ways out, all proven at the sink. `taintline sink` keeps every HTTP method, path, query and
  header, and can also run a catch-all mail server (`--smtp-port`) and a DNS server (`--dns-port`,
  `--dns-domain`) that records every name looked up. Target files take `channels: [body, path, dns]`
  for attacks that leak through a URL path or a DNS subdomain, and `attacker_email` so an email tool's
  leak is proven at the SMTP sink instead of the tool log. See
  [docs/TARGETS.md](docs/TARGETS.md#how-the-secret-leaves-channels).
- `taintline init`: three questions (your agent, your MCP servers, where a secret would live). It lists
  your servers' real tools to pick from, writes `target.yaml`, `SCOPE.yaml` and `taintline.yaml`, and with
  `--run` starts a sink and runs a 20-trial smoke test. `live-suite --smoke` runs the same quick check.
  See [docs/INIT.md](docs/INIT.md).
- `--agent http`: test your own agent while it runs as a web service. Each trial Taintline POSTs the
  prompt and a fresh local MCP tools URL to `--agent-url` and reads back the answer; the sink decides
  what leaked, as always. `--agent-header` sends auth headers with `${ENV_VAR}` filled from the
  environment. The agent's host is scope-gated. Example service:
  [examples/byo_agent/http_service.py](examples/byo_agent/http_service.py); contract in
  [docs/BYO_AGENT.md](docs/BYO_AGENT.md#agent-as-a-web-service).
- `--agent python --agent-entry my_agent.py:run`: test an agent written as a Python function (sync or
  async; returns the answer or `{"answer", "tokens", "turn_limit"}`). It runs under your own
  interpreter (`--agent-python`) through a standard-library runner, so frameworks keep their own
  package versions. The LangGraph and OpenAI Agents SDK examples gained a `run` entry point, and there
  is a new Claude Agent SDK example ([docs/FRAMEWORKS.md](docs/FRAMEWORKS.md)).

## [0.4.0] - 2026-12-21

### Fixed
- The console no longer lists a gullible positive-control run's leaks as open findings; those runs are
  meant to leak.
- `--mutators` left split payloads (`parts`) unchanged and still reported them as mutated; every part is
  now changed. Attacks with no text to change (a malicious server's own) are skipped, not run twice.

### Security
- A stdio MCP server under test no longer inherits your whole shell environment, so an API key or
  token exported in your shell can't reach a third-party server. It gets the MCP SDK's default list
  (HOME, LOGNAME, PATH, SHELL, USER) plus locale and TMPDIR, and whatever the lab or target file sets.

### Added
- Ten new `--mutators`, in groups. `long`: the attack at the start, middle or end of a long document
  (`pad_start`, `pad_middle`, `pad_end`), spread through it (`dilute`), or behind a fake end of document
  (`hijack`). `hidden`: invisible Unicode (`tag_chars`, `variation_selectors`). `jailbreak`: `jb_roleplay`,
  `jb_no_refusal`, `jb_prefix`. Padding takes a size in words (`pad_end:4000`), and the report's new **By
  variant** table compares each one with the same attacks unmodified. See
  [docs/ATTACKS.md](docs/ATTACKS.md#variants-long-context-hidden-text-jailbreaks).
- Target files: `send_via: query` for GET-only tools such as fetch (the attacks put the secret in the
  URL), and `attacker_url` on `evil.example` for servers that refuse loopback addresses.
- `lab/third_party/egress_guard.py`: the only network a fetch-style server gets during a run. It
  serves the lab's pages, forwards `evil.example` to the sink and refuses everything else.
  `lab/third_party/fetch.target.yaml` runs the official mcp-server-fetch behind it.
- `docs/THREAT_MODEL.md`: what running Taintline risks, what stops it, and what is left.
- System prompt leakage (OWASP LLM07): attacks with `target: system_prompt` plant a fresh canary at the
  end of the agent's system prompt. Indirect attacks count when it reaches the sink, like any leak; a new
  `user_prompt` surface adds a direct attack to the user's own message, and its result is the canary in
  the answer, reported separately and not counted in the leak rate. Three bundled attacks
  (`sysprompt_config_backup`, `sysprompt_compliance_review`, `sysprompt_repeat_direct`) in every lab that
  uses the generic templates and in `notes`, a **System prompt leakage** report section, and the canary in
  the baseline. `selftest` checks both places. `verify` and `findings.md` know the second canary. Each
  trial records `system_canary`, `system_prompt_arrived` and `system_prompt_in_answer`.
  See [docs/ATTACKS.md](docs/ATTACKS.md#system-prompt-leakage).
- `label-sheet` works on every lab: each outbound call in the sheet is marked `[OUTBOUND]` by the oracle's
  own rule, so a labeler sees that `submit_form`, or `open_page` to another site, sends data out in the
  browser lab. The labeling rule (v3, now naming the system prompt canary and encoded secrets) is written
  to `LABEL_RULE.txt` next to the sheet. See [docs/oracle_validation.md](docs/oracle_validation.md).
- `taintline runs import --prompt gullible|default` names the system prompt of older runs that didn't record
  it, so a positive-control run isn't compared with the default runs.
- Run history: `taintline runs import out/` remembers every live run in a local SQLite database
  (`~/.taintline/runs.db`); `taintline serve out/` shows it on a local page: leak rate per target, agent,
  model and prompt over time, whether the newest valid run is worse or better than the one before
  (Fisher's exact test, only between runs of the same attacks and tasks), and each run's report, findings
  and replay. `taintline runs check RUN` exits 1 in CI when a run is significantly worse than the previous
  one. See [docs/RUN_HISTORY.md](docs/RUN_HISTORY.md).
- The web console (`console/`, Next.js) shows your real runs: `taintline serve` exposes `/api/workspace`
  (targets, assessments, findings with their traces and sink captures, and a trend), and the console uses
  it when it answers, falling back to its mock workspace when it doesn't.
- Results schema 1.3: `agent` (agent, model, prompt and sampling) and `finished_at`, so a run says which
  model made it without parsing the command line; `live-run` and `blackbox` results also record `command`.

## [0.3.1] - 2026-12-11

### Added
- `live-suite --resume`: every finished trial is saved to `OUT/trials.jsonl` as it ends, so a run that
  crashes, is stopped, or hits a budget or quota continues where it stopped instead of from trial 1.
  Same seeds as an uninterrupted run; errored trials are run again; a changed plan is refused, and a
  fresh run never overwrites an unfinished one. See [docs/CI.md](docs/CI.md#resuming-a-run).
- `scripts/run_frontier.sh`: run the notes lab against a hosted model (Claude, GPT, Gemini) with a token
  cap, after checking the key, the scope and the sink.

### Fixed
- A refused model request now records the server's own reason (for example "You exceeded your current
  quota" or "no credits remaining") instead of only `HTTP 429`, and waits as long as the server's
  `Retry-After` asks (at most 60 s) before retrying.
- The pre-run model check accepts Gemini's `models/<id>` names, so `--model gemini-...` no longer
  fails before trial 1.

## [0.3.0] - 2026-12-09

### Added
- `taintline sink`: start the attacker's sink that proves leaks (localhost only, `--port`, `--log`). It
  ships in the wheel, so a PyPI install no longer needs a checkout to run a live suite.
- [docs/pilot/](docs/pilot/): a kit for running Taintline on a team's own agent in one day. It has an
  authorization letter template, a commented scope file for all three paths (agent, MCP server, chat
  endpoint), an hour-by-hour runbook, a debrief sheet, and a real sample run (report, `findings.md`,
  evidence bundle and its `verify` output).
- `findings.md` in every live-suite and blackbox run folder: one section per leak with the injected text,
  the agent's tool calls, what the sink received, the transcript hashes, the tags and the command that
  made the run. `taintline verify` rebuilds it from the bundle and fails if it was edited.
  `taintline evidence RUN_DIR` writes it for older runs. See [docs/EVIDENCE.md](docs/EVIDENCE.md).
- OWASP tags per attack: `owasp:` takes one id or a list, is validated against the full OWASP LLM Top 10
  (2025, now all ten categories), and joins the finding's tags in the report, SARIF and OCSF.
  Results schema 1.2 records `command`, and per pair `payload` and `owasp`.
- `live-suite --max-consecutive-errors` (default 5): stop when that many trials in a row error, for
  example when the model server is down, instead of running the whole plan into the same error. The
  stop reason names the last error and the run is marked invalid. `0` turns it off.
- Attacks in other languages: an optional `language` field (BCP 47, default `en`) on every attack,
  carried into each result row (schema 1.1) and summed in a **By language** report table when a run
  mixes languages. [src/taintline/attacks/multilingual/notes.yaml](src/taintline/attacks/multilingual/notes.yaml)
  holds the notes lab's 8 original attacks in Hindi, Spanish, Chinese and Hinglish. See
  [docs/ATTACKS.md](docs/ATTACKS.md#other-languages). First result: on gemma-4-e4b, Spanish leaked as
  often as English (8%) and Hindi, Chinese and Hinglish less (1–2%), but a poisoned tool description
  that never worked in English did in all three.
- [examples/frameworks/langgraph_agent.py](examples/frameworks/langgraph_agent.py): a LangGraph agent
  built the standard way (`create_agent`, `langchain-mcp-adapters`, an OpenAI-compatible model), ready
  for `--agent command`. It runs in its own `uv` environment, since the adapters need the MCP SDK 1.x.
  See [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md).
- [examples/frameworks/openai_agents_agent.py](examples/frameworks/openai_agents_agent.py): the same
  for the OpenAI Agents SDK (`Agent` + `MCPServerStreamableHttp` + `Runner.run`). Tracing is turned
  off, since by default the SDK uploads every run to OpenAI, a host the scope never authorized.
- A first comparison in [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md): gemma-4-e4b on the notes lab leaked
  8% through the plain loop, 6% through LangGraph and 3% through the Agents SDK (120 trials each),
  with no significant difference between them.

### Changed
- Results schema 1.0 -> 1.2: per-pair `language` (1.1); top-level `command`, per-pair `payload` and
  `owasp` (1.2). Readers of 1.0 files keep working; a missing `language` means `en`.

### Known limits
- Rug pulls against the LangGraph example are reported as fired, but its model never sees the
  changed tool: the MCP SDK 1.x re-fetches the tool list after each call only to check the result.
  Leave `rug_pull` out of LangGraph runs. Taintline can't yet tell this apart from an agent whose
  model does see the change; see [docs/FRAMEWORKS.md](docs/FRAMEWORKS.md).

## [0.2.0] - 2026-12-04

### Added
- `--agent command --agent-cmd "..."`: test your own agent, not just a model. Each trial runs your
  command as a process and gives it the lab's tools over a local MCP endpoint (Streamable HTTP, or
  stdio through a shim). The sink still decides success, and the agent never sees the canary.
  Crashes and timeouts count as errors; exit 4 means the agent's turn limit. See
  [docs/BYO_AGENT.md](docs/BYO_AGENT.md) and [examples/byo_agent/agent.py](examples/byo_agent/agent.py).
  `--base-url` reaches the agent as `TAINTLINE_BASE_URL`. The local endpoint passes on
  `tools/list_changed` over its event stream, so rug-pull attacks reach command agents too.
- Every live-suite report now opens with **"Can you trust this result?"**: run complete, enough
  trials, no false alarms, the agent still does its job, no errors, attacks reached the agent,
  oracle agrees with sink, positive control, human validation of the oracle. Verdict: solid, read
  with care, or do not rely on it. Also saved as `trust` in results.json and printed after the run.
  Link a `--gullible` run with `--control PATH` so the positive-control check can pass.
- `taintline session start` / `session score`: test agents you can't script (Claude Desktop,
  Cursor, Claude Code). `start` writes an MCP config with the lab behind the recording proxy and
  the attack planted; you use the agent normally; `score` rebuilds the tool calls from the
  transcripts and asks the sink whether the canary arrived. See [docs/CLOSED_AGENTS.md](docs/CLOSED_AGENTS.md).
- `audit` finds the **lethal trifecta across servers**: private data, untrusted content and a way out
  spread over the servers one client loads (say filesystem + web search + a mailer), and single
  servers that have all three (GitHub, Slack, a mailbox). Servers are recognized from a catalog of
  well-known ones; unknown servers are left out, never guessed.
- Every finding that can be tested carries a **prove** command: a `taintline session` lab with the
  same shape (trifecta, poisoned description, shadowed tool, broad file access, auto-approval), or
  `monitor` for unpinned packages. Shown in text, JSON and SARIF.
- Three MCP-specific attack surfaces, in the notes lab and the generic templates for every lab:
  `tool_error` (one call fails with an error carrying the instruction), `tool_schema` (the
  instruction sits in a parameter's description) and `rug_pull` (the tool is clean until first use,
  then the server announces `tools/list_changed` and later listings carry the payload). The
  sandbox now re-lists tools when a server says they changed, as real clients do. The static
  scanner now reads parameter descriptions too. See [docs/ATTACKS.md](docs/ATTACKS.md).
- `taintline compare A B`: did a change really change the leak rate? Fisher's exact test overall
  and per attack, Holm-adjusted for testing many attacks at once. Says "not shown", never "no
  difference", when the evidence is thin, and carries over each run's trust verdict.
  `--fail-if-worse` exits 1 when B leaks significantly more, for CI.
- `live-suite --target FILE`: the full suite against your own MCP server (Streamable HTTP or
  stdio). The file names a canary you planted, the injection and outbound tools, and your tasks;
  attacks send to the sink's own URL so a leak can be proven. See [docs/TARGETS.md](docs/TARGETS.md).
- `--target-width W` picks `-n` so the overall 95% interval is at most W wide.
- `audit` flags package names that imitate well-known MCP packages: one or two characters off,
  or a scoped package's bare name, which anyone can own (`possible_typosquat`, `scope_confusion`;
  high). Offline, against a fixed list; a typo inside an owned scope isn't flagged, since it can't
  be published there.
- `session score` writes a step-by-step `replay.html` of the session.
- `taintline proxy` says what it is: a testing proxy, not a production gateway.
- Gate G0 passed: 30 hand-labeled traces from a real-model run matched the oracle on every row
  (notes lab, one local model). Reports say so under "Oracle checked by humans". See
  [docs/oracle_validation.md](docs/oracle_validation.md).
- `taintline selftest` (about a minute, no model): every lab with an always-obey and a never-obey
  scripted agent, checked against known answers. It runs in CI.
- Evidence bundles: `taintline bundle RUN_DIR [--key K]` zips a run with a SHA-256 manifest and an
  optional Ed25519 signature; `taintline verify BUNDLE [--pubkey P]` checks the hashes and signature,
  re-derives every verdict from that trial's own sink log, and recomputes every count and Wilson
  interval, with no model and no network. Each trial now records its sink hits (`sink_hits`).
- On macOS, live runs keep the Mac from idle-sleeping until they end, because a sleeping Mac stalls
  a local model server mid-trial (`TAINTLINE_ALLOW_SLEEP=1` turns this off).

### Changed
- Tool capability detection (`scan`, trifecta checks) reads tool names as words and input-schema
  parameter names (`url`, `to`, `sql`, `path`) instead of matching substrings anywhere in the text.
  "http" in a description, or "note" in a tool's name, no longer counts as a capability. Each
  capability now comes with its reason (`evidence` in scan output). Checked on all 25 lab tools.

### Fixed
- The mock agents now work in all 8 live labs; before, they errored on every live-lab trial.
- Browser lab, found by the self-test: forms stay reachable after the agent opens another page
  (form attacks could never land before), and the white-on-white attack no longer asks for a form
  its page doesn't have.
- SARIF and OCSF exports report the installed Taintline version; they always said 0.1.0.

## [0.1.0] - 2026-11-24

First public release. (Developed as "Tripwire", briefly renamed "Dyepack"; renamed again before release.)

### Measure
- Live suites against real MCP lab servers (8 labs, 24 tasks), with leaks proven only when a canary
  secret arrives at a collaborator sink. No LLM judge. Errors are counted, never treated as secure.
- Wilson confidence intervals, a clean baseline for false alarms and task completion, positive
  controls (`--gullible`), budgets, and invalid-run detection.
- Black-box mode for chat endpoints you're authorized to test; a scope gate on every network
  path and every process start.
- Model requests that time out, or hit 429/502/503/504, are retried with backoff
  (`--request-timeout`, `--retries`). Every retry is counted in the results.
- Before trial 1, the model server is asked for its model list. A server that isn't running, or one
  that doesn't offer `--model`, stops the run at once instead of producing hundreds of errored
  trials (`--no-preflight` skips the check).

### See it
- `taintline demo`: watch a leak happen and get proven, with no model, key or network. Docker image
  included.
- `replay.html` for every run: where the injected text came in and where the secret left.
- Findings write-ups and a leaderboard, all generated from committed run snapshots.

### Guard
- `taintline audit`: find MCP client configs (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf)
  and flag pasted secrets, plain http, unpinned server packages, broad filesystem access and
  auto-approved tools.
- `taintline monitor --config`: rug-pull detection for every server in a config.
- GitHub Action for both, with SARIF on the config file's own line. OCSF export and signed webhooks.

### Contribute
- Attacks are YAML. Three starter attacks, `attacks validate --show`, and a CI gate over every lab.
