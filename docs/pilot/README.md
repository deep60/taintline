# Pilot kit: test your agent in one day

A free pilot for security and AI-platform teams. In one working day you find out whether your agent
can be talked into sending a secret to an attacker, with proof a reviewer can check.

## What you get
- **A leak rate with a confidence interval**: how often a planted fake secret actually reached the
  attacker, out of how many tries. Not an LLM's opinion: the secret either arrived at the attacker's
  server or it didn't.
- **One readable page per leak** (`findings.md`): the injected text, every tool call your agent made,
  what the attacker received, tagged with OWASP LLM Top 10, MITRE ATLAS and NIST 800-53.
- **A signed evidence bundle** anyone can re-check without rerunning anything (`taintline verify`).
- **A baseline**: the same tasks with no attack, so you see the attacks don't simply break your agent.

See what the output looks like: [sample/](sample/).

## Three ways to run it

| You bring | Taintline brings | Guide |
|---|---|---|
| **Your agent** (any language or framework that can run as a command) | lab MCP servers with planted fake secrets, the attacks, the attacker's server | [BYO_AGENT.md](../BYO_AGENT.md), [FRAMEWORKS.md](../FRAMEWORKS.md) |
| **Your MCP server**, with one fake secret you plant | an agent, the attacks, the attacker's server | [TARGETS.md](../TARGETS.md) |
| **Your chat endpoint** (black box: you can't change the agent) | the attacks and the attacker's server | [BLACKBOX.md](../BLACKBOX.md) |

Most teams start with the first: it tests the agent you ship, with its own prompt and guardrails.

## What never happens
- **No real secrets.** Every secret is a fake canary made for one trial (or one you plant yourself).
- **Nothing leaves your machine** unless your own agent calls a hosted model. With a local model
  (LM Studio, Ollama) the whole run is offline. Taintline has no telemetry.
- **Nothing outside your scope file.** Taintline refuses any host, server or process not listed in
  `SCOPE.yaml`, including its own attacker server.
- **No production traffic.** Run against a staging copy or the bundled labs.

## The day, in short
1. Sign the [authorization](AUTHORIZATION.md) (who allows the test, what, when).
2. Fill in the [scope file](SCOPE.pilot.yaml).
3. Follow the [runbook](RUNBOOK.md): install, self-test, connect your agent, run, bundle.
4. Review the results together and fill in the [debrief](DEBRIEF.md).

## What we ask in return
30 minutes at the end of the day, and the debrief notes: what was useful, what was missing, what would
make you run this every week. That shapes what gets built next.
