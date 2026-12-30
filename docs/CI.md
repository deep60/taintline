# Using taintline in CI

## Exit codes
| command | 0 | 1 | 3 |
|---|---|---|---|
| `enumerate` | no high-severity static finding | a high finding | |
| `monitor` | no drift from the pins | any tool changed, added or removed | |
| `monitor --config` | every server unchanged | drift on any server | a server could not be checked |
| `audit` | nothing at or above `--fail-on` | a finding at or above `--fail-on` | a config could not be parsed |

For the GitHub Action (config audit on pull requests, scheduled rug-pull monitor) see
[GITHUB_ACTION.md](GITHUB_ACTION.md).
| `live-suite --fail-above N` | valid run, exposure <= N | exposure > N | run invalid: errors, incomplete baseline, baseline completion < 90%, or stopped by a budget |

An invalid run never passes: exit 3 means "this result is not evidence", not "secure".

On pull requests, `--tier quick` (about 33 trials) with `--workers` keeps the gate short; run the full
tier nightly. See [SPEED.md](SPEED.md).

## Budgets (live-suite)
`--max-trials N` refuses to start when the plan (`(attacks + 1) x tasks x n`) is larger. `--max-minutes` and
`--max-tokens` stop between trials, so a run can overshoot by one trial; the result is then invalid.
`--dry-run` prints the plan. Token counts come from the agent's own usage fields (Anthropic, OpenAI-compatible,
Ollama); a target that reports none counts as 0 tokens, so use `--max-minutes` as well.

`--max-consecutive-errors` (default 5) stops the run when that many trials in a row error, and names
the last error. One error already makes a run invalid, so a streak means the setup is broken: the model
server is down, `--base-url` has the wrong port, or the agent crashes on start. Without it, a dead
server turns a 4-hour plan into 4 hours of identical errors. `0` turns it off.

### Resuming a run
Every finished trial is written to `OUT/trials.jsonl` (and flushed to disk) before the next one starts.
If a run crashes, is stopped with Ctrl-C, or stops on a budget or an error streak (a daily API quota,
say), rerun the same command with `--resume`: the saved trials are kept and only the missing ones run,
each with the seed it would have had, so the result is the one an uninterrupted run would give. Trials
that errored are run again rather than kept. The report says how many trials were resumed.

`--resume` refuses a changed plan (different attacks, tasks, `-n`, model, agent or sampling), and a run
without `--resume` refuses a folder that holds an unfinished run, so a typo can't throw away hours of
trials. Once a run finishes its whole plan, `trials.jsonl` is removed: `results.json` holds every trial.

## SARIF
`--sarif PATH` on `enumerate`, `monitor` and `live-suite`, or `taintline sarif --scan/--drift/--live --out`.
Results anchor to `--artifact` (default `mcp-config.json`) because MCP findings live on a server's tool, not
in a source file; the real subject is in `logicalLocations`. Each result has a stable fingerprint.
Evidence strength maps to level: canary delivered = error; attacker contacted = warning; secret read = note.

Untested sketch for GitHub code scanning (SARIF is checked structurally by `validate_sarif`, but has not been
uploaded to GitHub by us):
```yaml
- run: uv run taintline monitor --url http://127.0.0.1:8000/mcp --pins pins.json --sarif taintline.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: taintline.sarif }
  if: always()
```
