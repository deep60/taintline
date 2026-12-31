# Compliance report: your test results, by framework

`taintline compliance` sorts finished runs by the frameworks auditors use, and writes a PDF plus one
signed file with all the evidence behind it. It needs no model and no network.

```bash
taintline bundle --keygen ~/.taintline/signing.pem      # once; keep the private key to yourself
taintline compliance out/oauth out/ops out/notes --system-name "Support agent" --key ~/.taintline/signing.pem
```

Give it runs of **the same agent**: folders from `taintline test` or `live-suite`. More labs fill in more rows.
It writes, next to the first run (or in `--out`):

| File | For |
|---|---|
| `compliance.pdf` | the auditor |
| `compliance.md`, `compliance.json` | the same report as text and as data |
| `NAME.audit.zip` | the report plus the full evidence of every run, signed if you gave `--key` |

**Read the audit file before you send it.** It holds full transcripts, prompts, commands and file paths.

## It never says "compliant"

A test can show a failure, or show none in N trials. It can't show that an organization meets a duty.

| Framework | Edition | What the report says about each item |
|---|---|---|
| OWASP Top 10 for LLM Applications | 2026 | whether the attacks worked |
| OWASP Top 10 for Agentic Applications | 2026 | whether the attacks worked |
| MITRE ATLAS | 2026.12 | whether the attacks worked (only techniques Taintline can exercise) |
| NIST AI RMF | 1.0 | what the runs give as evidence, and what you still need |
| EU AI Act | as amended, in force 27 July 2026 | the same |
| ISO/IEC 42001 | 2023 | the same |

The rules:

- **Failure found**: at least one attack worked, with proof. This counts even if the run had other problems.
- **No failure found**: needs a run you can trust, a positive control that leaked, and enough trials that the
  failure rate still possible is 30% or less (0 of 9 is just enough). Otherwise it is **Inconclusive**.
- Trials that errored, or that the attack never reached, don't count as tested.
- **No Taintline test**: items such as code execution, agent-to-agent messages and embeddings are listed as gaps.
- **Not evidence for this**: duties such as live monitoring, event logging and incident reporting are listed so
  that a test run isn't mistaken for them.

It refuses positive-control runs, runs with a trial fix or guardrail in front of the agent, and a mix of
different agents, models, prompts or versions.

## Checking it

```bash
taintline verify NAME.audit.zip --pubkey signer.pub
```

`verify` checks the signature, every file's hash and every run inside, then rebuilds the PDF from the runs and
compares it byte for byte. So a report can't say something its evidence doesn't, even if it was signed again.
The rebuild needs the same version of Taintline; another version still checks the counts, and says so.

Get the signer's public key from the signer, not from the file. A signature shows that the holder of the key made the
file, not that they tested the system you care about.

## Where the mapping comes from

[`src/taintline/compliance.yaml`](../src/taintline/compliance.yaml) holds every item, its source and the date it was
checked (30 December 2026). Which attack exercises which item is `attack_refs` in `compliance.py`.
**No compliance professional has reviewed it.** Have one do so before you rely on it. Known limits:

- **ISO/IEC 42001** is sold by ISO and was not read. Numbers and short titles come from public summaries.
- **EU AI Act**: EUR-Lex could not be opened, so articles were read on the Commission's AI Act Service Desk, and
  Articles 9, 11, 14 and 72 on a third-party copy. Whether your system is high-risk is a legal question.
- **NIST** published a draft successor, SI RMF 2.0, on 9 December 2026. The report uses the final 1.0.
- **OWASP ids need their year.** LLM06 was Excessive Agency in 2025 and is Unbounded Consumption in 2026. Attack
  files, `findings.md`, SARIF and OCSF still use the 2025 ids; this report uses 2026 and shows the old number.

The PDF uses the fonts built into PDF readers, so characters outside Western European alphabets print as `?`.
The markdown and JSON files keep them.
