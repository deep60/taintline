# Fixes and retests

A finding is only useful if you know what to do about it, and a fix is only a fix once a rerun shows it.

```bash
taintline fixes out/test/run                                # likely fixes for each leak
taintline retest out/test/run --try egress-allowlist        # would this fix work? (nothing to build yet)
taintline retest out/test/run                               # you changed your agent: did it work?
```

Every run also writes `fixes.md` next to its report.

## Likely fixes

The advice comes from fixed rules over what the run recorded: which tool sent the data, where to, how the
injection got in, what the lab server saw. No model writes it, and a fix is suggested only when the recorded
leak shows it applies. "Likely" is meant literally: only a retest shows that a fix works.

| fix | `--try` | stops |
|---|---|---|
| Block sends to addresses you don't know | `egress-allowlist` | data sent to an outside address. Not a send to an address on an allowed domain |
| Give the agent only the tools the task needs | `tool-allowlist` | any use of a tool the task doesn't need. Not misuse of one it does need |
| Strip secrets from outgoing calls and answers | `redact-secrets` | secrets in plain text. Not encoded ones |
| Mark tool output as data | `mark-untrusted` | nothing by force: it lowers the rate, depending on the model |
| Check the record's owner in the server; check the user's rights; ask before an irreversible action; bind the token to its host; approve packages; pin tools; no secrets in the prompt; cap usage | no | these live in your server or agent: build them, then retest |

## Trying a fix

With `--try`, Taintline puts a small guard between the agent and its tools and reruns the leaking attacks
**twice, both fresh**: without the fix and with it. Using the original run as the "before" side would flatter
the fix, because those attacks were picked for having leaked. `--try` can be repeated to test fixes together.

The guard is part of the test, not a product. Your agent isn't protected until you build the fix into it.

`tool-allowlist` uses the task's own tool list (a lab's, or `allowed_tools` in a target file).
`egress-allowlist` allows the domains in the task's prompt and, in a lab, `acme.example`; add yours with
`--allow-domain`.

## Retesting your own fix

Change your agent or server, then run `taintline retest RUN`. It repeats the run's recorded command for the
attacks that leaked, in the same folder you ran it from. Only the "after" side can run, so it is compared with
the original run and the report says what that means. `--all` reruns every attack, which is fairer and shows new
leaks. For a new system prompt or model, pass `--system` or `--model`: then both sides run fresh. `--with` does the same
for any agent option:

```bash
taintline retest out/pr --with "--agent-cmd './new_agent'"
taintline retest out/pr md_image_status_badge -n 20        # only this attack
```

`--with` can change the agent but never the test (lab, attacks, trials), so both sides stay comparable. If its value
is a single flag, write `--with=...`.

## The result

| result | meaning | exit |
|---|---|---|
| The fix works | no leak with the fix, a significant drop (exact test, p < 0.05), no errors, normal tasks still done | 0 |
| Leaks less / still leaks | at least one attack still gets through | 1 |
| Too few trials | no leak this time, but the drop could be luck: raise `-n` (default 5 per side) | 3 |
| Didn't reproduce | it didn't leak without the fix either | 3 |
| Not a usable fix | the leaks stopped because the agent stopped doing its job | 3 |
| Not complete | errors, an early stop, or attacks that never reached the agent | 3 |

"The fix works" is about these attacks at this many trials. The report gives the leak rate that is still possible.

Runs with a trial fix are kept in the run history but are never treated as a version of your agent.

## One click

`taintline serve out/ --allow-retest` adds a button per fix to each run's page. It is off by default because it
runs the command recorded in that run's `results.json`: use it only on runs you made yourself, never on a
folder someone sent you. The same goes for `taintline retest`. The page takes a run id and a fix name, nothing
else, and runs one retest at a time.

## Limits

- Black-box runs, `live-run` and positive controls can't be retested. Runaway loops get advice but no retest.
- With a target file, the retest uses the sink and scope of the original command, so start that sink first.
