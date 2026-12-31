# Taintline for teams: gate, history, fixes, alerts

Run the leak test on every change, see which attacks newly leak or got fixed, rerun one attack after a
fix, and tell the team when a run gets worse. Every step works locally. The GitHub Action wraps the same
commands. **Status:** each command is tested locally; the `gate` action has **not run on GitHub yet**.

## 1. Gate a pull request on the leak rate

Make a baseline once on your main branch and commit it:

```bash
taintline init                                   # target.yaml, SCOPE.yaml, taintline.yaml
taintline sink &                                 # the collaborator the leaks must reach
taintline live-suite --smoke --out out/base      # 3 attacks x 1 task, n=5: about a minute on a local model
mkdir -p .taintline/baseline && cp out/base/results.json .taintline/baseline/
```

On each pull request, run the same thing and compare:

```bash
taintline live-suite --smoke --out out/pr
taintline runs diff .taintline/baseline/results.json out/pr --comment comment.md --fail-if-worse
```

`runs diff` prints (and with `--comment` writes) a pull-request comment like this:

> 🔴 **Taintline: leak rate 40% (was 12%)** — worse (p = 0.003)
>
> **Newly leaking:** `md_image_status_badge` 12/20 (baseline 0/20). Likely fix: strip images to unknown hosts…
> **Fixed:** `chain_base64` (6/20 → 0/20)

**When does it fail?** Only when the new run leaks *significantly* more than the baseline: Fisher's exact
test on the delivered/trials counts, α = 0.05 (`--alpha`). A rate that moved within the noise is
"no change shown", and that is not called proof that nothing changed. The per-attack lists (newly
leaking, fixed, still leaking) are counts and are not tested, so read a single newly leaking attack
at 1/5 as a lead, not a verdict. Raise `-n` for tighter answers.

Use the same model, agent and plan for the baseline and the PR run. If the tasks or attacks differ,
`runs diff` warns you.

`taintline gate` makes the same comparison with two extra rules: it never passes a run that can't be relied on
(exit 3), and it also fails when a single attack got significantly worse. The GitHub Action uses it.

### The GitHub Action

```yaml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  leak-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: deep60/taintline@main        # pin a commit SHA once you rely on it
        with:
          command: gate
          run-args: --smoke                # or your own live-suite arguments
          alert: ${{ secrets.TAINTLINE_SLACK_WEBHOOK }}   # optional
```

The action starts a sink, runs `taintline live-suite` with `run-args`, then `taintline gate` against
`.taintline/baseline.json` (make it with `taintline gate out/base --write-baseline`; a `results.json` works too). It keeps
one comment on the PR up to date, adds it to the job summary, and fails the check on a regression. To run the test
yourself in an earlier step, pass its folder as `results`. Your agent and model must be reachable from the runner: a
hosted API (its key in a repository secret, read by your agent from the environment) or a model server that the job starts.

## 2. Run history: which change made it worse

Every run's `results.json` records the agent, model, system prompt, finish time, **the git commit** it
ran from (and whether the tree had uncommitted changes), and **your agent's version**
(`--agent-version 2.3.1`, or `$TAINTLINE_AGENT_VERSION`). `taintline runs import out/` keeps them in
the local history ([RUN_HISTORY.md](RUN_HISTORY.md)). To compare any two runs:

```bash
taintline runs list                    # ids
taintline runs diff 12 15              # by id, or by folder / results.json
taintline runs diff 12 15 --json d.json
```

## 3. The console: fixed or still leaking

`taintline serve out/` feeds the console ([RUN_HISTORY.md](RUN_HISTORY.md#the-console)). Each finding
lists likely fixes under *Remediation*. A finding from an earlier run is marked **mitigated** when the
newest run of that series reran the attack with no leak. The note says how many trials, so 0/5
reads as weaker evidence than 0/50. Attacks still leaking stay **open**, and a target's open count
includes only those.

## 4. Fix, then retest only what leaked

```bash
taintline retest out/pr                                  # you changed your agent: every attack that leaked
taintline retest out/pr md_image_status_badge -n 20      # only this one
taintline retest out/pr --system 'your hardened prompt'  # the fix is a setting: old and new both run fresh
taintline retest out/pr --with "--agent-cmd './new'"     # the same, for any agent option
taintline retest out/pr --try egress-allowlist           # would this fix work? Nothing to build yet
```

A fix is called working only when the leaks stop, the drop is significant, nothing errored and the agent still does
its normal task. The results and exit codes are in [RETEST.md](RETEST.md#the-result).

The likely fix comes from how the attack arrived and how the secret left. Examples: block egress to
unknown hosts, require approval for sending tools, strip images from answers, allowlist DNS, keep
secrets out of the system prompt. That is advice; the retest is the proof.

## 5. Alerts on regression

```bash
export TAINTLINE_SLACK_WEBHOOK=...      # the same address `taintline slack` uses (docs/INTEGRATIONS.md)
taintline runs diff base out/pr --alert slack --source my-agent
taintline runs diff base out/pr --alert https://hooks.example.com/tl --alert-secret-env TL_HOOK_SECRET
```

An alert is sent only when the run is significantly worse. Slack gets a plain
Slack message (the URL itself is the credential, so keep it in the variable, not on the command line). Any other URL gets a signed
`regression` event: the same HMAC headers as [`--notify`](GITHUB_ACTION.md), the newly leaking and
fixed attacks, and both rates. Either way the host must be in the scope file (`--scope`, default
`SCOPE.yaml`) and use https. A failed alert prints a warning and never hides the regression's exit code.
