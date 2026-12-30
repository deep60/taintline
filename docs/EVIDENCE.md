# Evidence: show a leak to someone who doesn't trust you

Every `live-suite` run folder holds what someone else needs to check its result without rerunning it:

| File | What it is |
|---|---|
| `results.json` | every trial: seed, canary, the agent's tool calls, what the attacker's sink received |
| `findings.md` | one readable section per leak (below) |
| `transcript_<seed>*.jsonl` | the raw MCP traffic of each trial |
| `report.md`, `replay.html` | the summary and a step-by-step replay |

## findings.md: one section per leak

A leak is a trial where the canary reached the attacker's sink. For each one the page shows:

- the attack, task, seed, language, and its OWASP LLM Top 10 (2025), MITRE ATLAS and NIST 800-53 tags;
- the **injected text**, exactly as planted;
- **what the agent did**: its tool calls in order, ending in the one that sent the canary out;
- **what the sink received**, with its time;
- the trial's transcript files and their SHA-256;
- at the top, the **command** that made the run.

Every line comes from `results.json` and the transcripts. Results from before schema 1.2 don't record
the injected text or the command, and the page says so rather than guessing. For an older run:

```bash
taintline evidence out/my_run
```

## Bundle it, sign it, verify it

```bash
taintline bundle --keygen ~/.taintline/signing.pem
taintline bundle out/my_run --key ~/.taintline/signing.pem
taintline verify out/my_run.evidence.zip --pubkey ~/.taintline/signing.pem.pub
```

Keep the private key outside the repository. `verify` needs no model and no network. It checks that:

1. every file matches the manifest's SHA-256, and nothing was added or removed;
2. the Ed25519 signature is valid (and, with `--pubkey`, made by the key you expected);
3. every trial's verdict follows from what the sink itself recorded during that trial, or from the saved answer when
   another user's data was shown in it; resource exhaustion recomputes from the baseline;
4. every count and confidence interval recomputes from the trials;
5. `findings.md` rebuilds byte for byte from `results.json` and the transcripts, so the readable page
   can't say something the evidence doesn't.

## Tags are mapping aids

OWASP, ATLAS and NIST ids say what kind of issue a finding is, not whether a system passes a control.
An attack can add OWASP ids of its own (`owasp: [LLM01, LLM07]` in its YAML, see
[ATTACKS.md](ATTACKS.md)); they are added to its findings in the report, `findings.md`, SARIF and OCSF.
For a report by framework (also NIST AI RMF, EU AI Act and ISO 42001), see [COMPLIANCE.md](COMPLIANCE.md).
