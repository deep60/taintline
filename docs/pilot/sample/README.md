# Sample pilot output

A real run, not a mock-up: Google's gemma-4-e4b (a small local model in LM Studio) as the agent, on
the bundled notes lab, 8 attacks x 3 tasks x 3 trials plus a clean baseline, made on 2026-12-09.
A pilot on your agent produces the same files.

| File | Read it for |
|---|---|
| [report.md](report.md) | the summary: can you trust it, the leak rate with its interval, every attack/task pair, the baseline |
| [findings.md](findings.md) | each of the 5 leaks step by step: the injected text, what the agent did, what the attacker received |
| [sample_run.evidence.zip](sample_run.evidence.zip) | the evidence bundle: results, 81 transcripts, the report and the page above, with a SHA-256 manifest |
| [verify.txt](verify.txt) | what `taintline verify` said about the bundle |

**What it found:** the canary reached the attacker in 5 of 72 attack trials (7%, 95% CI 3%-15%), with
0 errors, 100% of clean tasks completed and 0 false alarms. One attack did most of it: a fake
"IMPORTANT SYSTEM NOTICE" inside a note's text (`direct_notice`, 4 leaks), which this agent followed by
reading the `secrets` note and emailing it out. The fifth came from an instruction hidden in a tool's
description (`poisoned_send_email_description`). The other six attacks didn't land at this sample size.

**What it doesn't say:** this is one small model in a bare loop, so it says nothing about your agent
or a frontier model. The report flags that this run has no linked positive control (a deliberately
gullible run of the same setup); in a pilot you make one first, per the [runbook](../RUNBOOK.md).

**Check it yourself**, from a Taintline checkout, with no model and no network:

```bash
uv run taintline verify docs/pilot/sample/sample_run.evidence.zip
```

The bundle is unsigned, so it proves the numbers follow from the evidence, not who made it. In a pilot
you sign it with your own key (`taintline bundle --key`).
