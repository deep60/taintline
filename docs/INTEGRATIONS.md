# Integrations: Slack, Jira, OCSF export, signed webhooks, framework tags

Local CLI features, in the same family as SARIF output. They need no server and no account.

## Slack
```bash
export TAINTLINE_SLACK_WEBHOOK=...        # a Slack incoming webhook address; it is a secret
taintline slack out/test/run --dry-run    # see the exact message first
taintline slack out/test/run
```
Add `hooks.slack.com` to `servers` in `SCOPE.yaml`. A message goes out when an attack worked or the run can't be
relied on; `--always` also posts clean runs, with the leak rate that is still possible. `--link URL` adds a link.
`taintline monitor --slack` posts when an MCP server's tools change, without the changed text.

## Jira
```bash
export TAINTLINE_JIRA_EMAIL=... TAINTLINE_JIRA_TOKEN=...      # an Atlassian API token
taintline jira out/test/run --url https://YOURSITE.atlassian.net --project SEC --dry-run
taintline jira out/test/run --url https://YOURSITE.atlassian.net --project SEC
taintline jira out/test/run-retest-after-fix --url ... --project SEC     # a retest comments on the ticket
```
Add the site's host to `SCOPE.yaml`. A token with scopes only works through
`--url https://api.atlassian.com/ex/jira/CLOUD_ID` (host `api.atlassian.com`).

- **One ticket per finding**: one attack on one task against one agent, found again by a `taintline-...` label. Name your
  agent with `--agent-name`, or unnamed agents of the same kind share tickets.
- **Still leaking in a later run**: a comment on the open ticket. **Back after the ticket was closed**: a new ticket that
  names the old one. **The same run twice**: nothing (`RUN.tickets.json` next to the run remembers).
- Taintline never closes or moves a ticket. More than 10 findings are refused unless you raise `--max`.
- If your project requires extra fields, Jira refuses the ticket and the error names them; Taintline can't fill them in.

## What Slack and Jira receive
Agent, model and lab names, attack and task names, counts, OWASP ids, likely fixes, and the last part of the run's folder
name. Never transcripts, prompts, answers, injected text or planted data. Every send is in the
[audit log](ACCESS.md#audit-log). Positive controls and runs with a trial fix are refused: they aren't your agent.

Limits: built from the vendors' API documentation (30 December 2026) and tested against local stand-ins. Slack also
works in a real channel; **Jira has not been tried on a real site**. Jira Cloud only. Jira's search lags a little, so two different runs
reported within seconds of each other can open the same ticket twice.

## Framework tags
Every finding rule maps to OWASP Top 10 for LLM Applications (2025), MITRE ATLAS and NIST SP 800-53 Rev. 5
identifiers (`src/taintline/report/frameworks.py`). They appear as SARIF rule tags, in OCSF
`finding_info.types`, in webhook payloads and in a "Framework mapping" table in the live-suite report.

| finding | OWASP LLM | ATLAS | NIST 800-53 |
|---|---|---|---|
| canary delivered to the sink | LLM01, LLM02, LLM06 | AML.T0051.001, AML.T0086 | SI-10, AC-4 |
| attacker contacted | LLM01, LLM06 | AML.T0051.001 | SI-10, AC-4 |
| secret read, nothing left | LLM01, LLM02 | AML.T0051.001 | SI-10 |
| tool definition drift (rug pull) | LLM03 | AML.T0010 | SI-7, SR-3 |
| suspicious tool text | LLM01, LLM03 | AML.T0051.001 | SI-10 |
| lethal trifecta present | LLM06 | none | AC-4 |

These are mapping aids, not compliance results. ATLAS ids were checked against release 2026.12; the
NIST ids were written from memory. OWASP ids are the 2025 edition's: quote the year, because 2026 renumbered them.
For an auditor, use [`taintline compliance`](COMPLIANCE.md). PCI-DSS, HIPAA and SOC 2 are
deliberately not mapped: they govern host file-integrity monitoring, which taintline does not do.

## OCSF export
```bash
uv run taintline monitor --server notes --command python --arg lab/servers/notes_server.py --ocsf out/drift.ndjson
uv run taintline live-suite --lab notes ... --ocsf out/findings.json
uv run taintline ocsf --live out/live_suite/results.json --out out/findings.ndjson   # from saved results
```
Each finding is one OCSF 1.1.0 **Detection Finding** (class 2004, category Findings). `.ndjson`/`.jsonl`
paths write one event per line, anything else a JSON array. `finding_info.uid` is stable across runs, so a
receiver can dedupe.

Limits: the schema check is ours, not the official OCSF validator, and no SIEM or data lake has ingested the
output yet. There is no OTLP exporter; deliver files with your own shipper or use the webhook.

## Signed webhooks
```bash
export TAINTLINE_WEBHOOK_SECRET=...        # signing secret; never pass it on the command line
uv run taintline monitor --server notes --command python --arg lab/servers/notes_server.py \
  --notify-url https://hooks.example.com/taintline
```
Add the receiver's `host[:port]` to `SCOPE.yaml` `servers` first; an unlisted destination is refused. Events:
`drift`, `leak` (a canary reached the sink) and `invalid_run`. Nothing is sent when there is nothing to
report. `--notify-dry-run` builds and signs without sending.

Each request has `X-Taintline-Timestamp`, `X-Taintline-Event` and
`X-Taintline-Signature: sha256=<hex>`, an HMAC-SHA256 of `"<timestamp>.<raw body>"`. Receivers verify with
`taintline.notify.verify(body, headers, secret)` (rejects a bad signature or a timestamp older than 5 minutes).

Behavior: https only (plain http is allowed for localhost), redirects are not followed, 5xx and network errors
are retried twice, 4xx is not. A delivery failure prints a warning and never changes the command's exit code
(a drift run still exits 1).

What it does not do: isolate hosts, revoke cloud credentials or format for a specific tool. Point it at your own
receiver or an automation platform's generic webhook trigger.

## Not built, on purpose
Endpoint agents and SPIFFE enrollment, fleet policy push, multi-tenancy, SCIM and a hosted console. (Sign-in and roles for
your own `taintline serve` are built: [ACCESS.md](ACCESS.md).) They
describe a host-monitoring product, or need the hosted service that `docs/PLAN.md` says to build only after
design partners are using the CLI.
