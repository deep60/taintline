# Build plan, step by step

Written 2026-11-28. This turns `docs/ENTERPRISE_PLAN.md` into an ordered checklist. Do the steps in
order. A step is finished only when its "done when" is true. **You** marks a step only you can do
(accounts, money, judgement, your labels); **Claude** marks a step I can build.

Rule: don't start a stage until the one before it meets its exit. The biggest risk is building the
enterprise server before anyone outside has used the CLI.

---

## Stage 0: Ship v0.1.0 (about 1 week)

| # | Step | Who | Done when |
|---|---|---|---|
| 0.1 | Label the 30 G0 rows in `out/g0_labels/labels_blank.csv` (`MY_LABEL` column). Use your own judgement and don't open `labels_key.json`. | You | Every row has a label. |
| 0.2 | Run `gate0`, write the agreement numbers into `docs/oracle_validation.md`, commit. | Claude | The doc shows agreement and an honest verdict. |
| 0.3 | Rerun the RedSage control run (`--gullible`, `out/rs_notes_control3`, about 1 hour). | You | 0 errors, baseline completion of at least 90%. |
| 0.4 | Point `scripts/build_findings.py` at the new runs, rebuild findings and the leaderboard, and report which numbers changed. | Claude | Findings show valid default and control runs. |
| 0.5 | Rebuild the Docker image and run `taintline demo` in it. | Claude | The demo passes inside the container. |
| 0.6 | PyPI: add a pending trusted publisher (owner `deep60`, repo `taintline`, workflow `release.yml`, environment `pypi`). On GitHub, create an environment called `pypi`. | You | Both exist. |
| 0.7 | Buy `taintline.dev` and run a USPTO search for "Taintline". | You | Domain owned, no conflicting mark. |
| 0.8 | Tag `v0.1.0`, watch the release workflow, then test `uv tool install taintline && taintline demo` on a clean machine. | Claude (tag after your OK) | Installed from PyPI and the demo passes. GHCR image published. |

**Exit:** anyone can install it in one command.

---

## Stage 1: Proof that it works on real agents (weeks 2 to 6)

Use local models first, because they're free and you've already chosen them. Add frontier models when you
have an API budget.

| # | Step | Who | Done when |
|---|---|---|---|
| 1.1 | One-page site on `taintline.dev`: what it is, the 60-second demo, install command, findings, link to GitHub. | Claude, you deploy | Site live. |
| 1.2 | **Hermes Agent target** (`--agent hermes`). Each trial serves the sandbox tools as a local MCP server, writes a temporary Hermes config, runs `hermes chat --oneshot`, and parses its stream-json output. Hermes's built-in tools must stay off. | You install Hermes, Claude builds | `live-suite --agent hermes` runs the notes lab on a local model with valid baselines. |
| 1.3 | **Framework targets**, one at a time: LangGraph, then OpenAI Agents SDK, then Bedrock Agents. Each is an adapter in `src/taintline/targets/` with tests. | Claude | Each runs at least one lab end to end on a local model. |
| 1.4 | **Real browser lab:** repeat the browser attacks against a real Playwright MCP server. | Claude, you approve install | A browser-lab run with a valid baseline. |
| 1.5 | **Signed evidence bundle:** a zip with the transcript, hashes, seed and sink log, and a `taintline verify` command to replay it. | Claude | An auditor can check a finding without trusting us. |
| 1.6 | **SARIF in GitHub code scanning** on a sample repo (the open M4 check). | Claude, you allow the push | Alerts visible in a repo's Security tab. |
| 1.7 | **Adaptive attacker:** after a failed attempt, mutate the payload and retry, within budget. The judge stays the sink. | Claude | The leak rate is reported separately for adaptive and static attacks. |
| 1.8 | **Frontier benchmark:** Claude, GPT and Gemini over APIs, 3 labs, n big enough for tight confidence intervals. | You add keys and budget, Claude runs | Public benchmark page with reproducible numbers on at least 3 models. |

**Exit:** a public page of reproducible numbers on real agent stacks.

---

## Stage 2: Design partners (weeks 4 to 12, overlapping Stage 1)

| # | Step | Who | Done when |
|---|---|---|---|
| 2.1 | Pilot kit: authorization letter template, `SCOPE.yaml` template, one-day runbook, sample report. | Claude | The kit is in `docs/pilot/`. |
| 2.2 | Contact 30 security or AI-platform teams and aim for 5 pilots (script in `docs/PLAN.md`). | You | 5 pilots booked. |
| 2.3 | Run pilots on their own agents, on their machines. Fix what breaks. | You and Claude | 3 partners have run it. |
| 2.4 | Black-box mode on one real, authorized copilot (the M6 check). | You and partner | One real external finding, or a clean result. |
| 2.5 | Write down every feature request and rank it. That list orders Stage 3. | You | Ranked list in `docs/pilot/asks.md`. |

**Exit:** 3 partners ran it and one says they would pay.

---

## Stage 3: Self-hosted enterprise server (months 3 to 6, only after Stage 2)

Build it in this order. Each step is usable on its own. Change the order if partners asked for something else in 2.5.

| # | Step | Done when |
|---|---|---|
| 3.1 | **Database and storage:** import existing JSON reports and pins into Postgres or SQLite through a `taintline server` command. | Past runs are queryable. |
| 3.2 | **API server:** register agents and MCP servers, start runs, read results (FastAPI). | A run starts over the API. |
| 3.3 | **Worker queue:** workers run today's engine in containers, and the scope gate is enforced on the server. | Runs execute in parallel and survive restarts. |
| 3.4 | **Scheduler:** nightly or on-change tests and monitors per agent. | A nightly run happens without anyone starting it. |
| 3.5 | **Dashboard:** exposure score per agent, trend lines, drift alerts, replay viewer. | A regression is visible in the UI. |
| 3.6 | **CI gate API:** fail a deploy above a leak-rate threshold. | A pipeline gets blocked by a real result. |
| 3.7 | **SSO (OIDC, then SAML), roles, audit log.** | Login through Okta or Azure AD works. Viewers can't launch attacks. |
| 3.8 | **Alerts and exports:** Slack and webhooks, OCSF to a real SIEM, SARIF. | An event lands in a real SIEM. |
| 3.9 | **Evidence packs** mapped to OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF and ISO 42001, checked by a compliance person. | An auditor accepts a pack. |
| 3.10 | **Policy gateway (runtime):** the proxy blocks tainted data from leaving, and blocks drifted MCP servers, in production. | Blocking works on a pilot with acceptable latency. |
| 3.11 | **Install:** Docker Compose first. | A partner installs it in under an hour. |

**Exit:** one paying customer running it on a schedule.

---

## Stage 4: Ready to sell to large companies (months 5 to 9)

| # | Step | Who |
|---|---|---|
| 4.1 | Signed releases, SBOM, vulnerability policy. | Claude |
| 4.2 | Helm chart and air-gapped install. | Claude |
| 4.3 | Data-handling policy, security questionnaire pack, support SLA. | You (Claude drafts) |
| 4.4 | Commercial license alongside MIT. | You and a lawyer |
| 4.5 | SOC 2 Type I. | You and an auditor |
| 4.6 | More coverage: RAG poisoning, memory poisoning, multi-agent chains, MCP registry scanning feed. | Claude |

---

## Right now

1. **You:** step 0.1 (the G0 labels) and step 0.3 (the control run). They can run at the same time.
2. **Claude:** steps 0.5 (Docker check) and 1.1 (site draft) can start now. Neither needs anything from you.
