# Evidence page per leak, and OWASP tags per attack

Step 4 of the build plan ("evidence bundles and OWASP tags"). Approved in conversation on 2026-12-09.

## Why
Bundles already prove a run's numbers: `taintline verify` re-checks hashes, signature, every verdict
against the sink log, and every interval (it passed on the 495-trial multilingual run). What a reviewer
can't do is read one leak: the report has per-pair tables and the bundle has raw JSONL. An auditor asking
"show me leak #3" should get one readable section, not a transcript dig. And OWASP tags exist per
finding rule only; the `owasp` field on attacks is never read, and the catalog lists 4 of the 10
OWASP LLM Top 10 (2025) categories.

## Goals
- `findings.md` in every live-suite run folder: one section per trial where the canary reached the sink,
  with the injected text, the agent's tool calls in order, the sink hit, seed, transcript file + SHA-256,
  tags, and the command to rerun. It lands in the bundle with everything else.
- `taintline verify` checks that `findings.md` regenerates byte-for-byte from `results.json`, so the
  readable page can't drift from the evidence.
- OWASP catalog complete (LLM01-LLM10, 2025); an attack's `owasp` (one id or a list) is validated and
  added to its findings' tags in the report, findings page and SARIF.

## Non-goals
- NIST AI RMF and ISO 42001 mappings: policy frameworks a test result doesn't map onto cleanly; needs a
  compliance reviewer first (as `docs/ENTERPRISE_PLAN.md` says).
- A PDF or HTML version; Markdown renders on GitHub and in any viewer.
- Changing what counts as a leak.

## Anti-goals
- A page that says more than the evidence: every line must come from `results.json`, nothing inferred.

## Approaches
1. **Write the page at the end of live-suite from `results.json` (picked).** Pure function of the
   results, so verify can regenerate and compare, and old runs can get a page with `taintline evidence`.
2. Write it during the run, trial by trial. Rejected: can't be regenerated or verified.
3. Extend `replay.html`. Rejected: HTML is harder to diff, sign-off and quote in a ticket.

## Decisions
- Results schema 1.1 -> 1.2: per pair `payload` (the injected text; split payloads joined with a
  marker) and `owasp` (list); top level `command` (the argv that made the run, shell-quoted).
- Runs from before 1.2: the page says "not recorded (results older than schema 1.2)" for the payload and
  command, rather than guessing.
- Long tool results are cut to 300 characters on the page; the transcript holds the full text and its
  hash is on the page.
- Contact-only trials (attacker reached, no canary) are counted in a line, not given sections.
- New command `taintline evidence RUN_DIR` (re)writes `findings.md` for an existing run.

## Left to the builder
Exact Markdown layout, ordering (by attack, then seed), and test fixtures.
