# Authorization to test

A template. Fill in the brackets, have the system owner sign it, and keep it with the evidence bundle.
It is not legal advice: if your organization has its own testing authorization form, use that instead
and attach the scope file to it.

---

**Authorization for adversarial testing of an AI agent**

**System owner** (the person or team who can authorize testing):
[name, role, organization, email]

**Tester** (who will run Taintline):
[name, role, organization, email]

**Systems in scope**, exactly as listed in the attached `SCOPE.yaml`:
- Agent: [name and version, e.g. "support-copilot, staging build 2026-12-01"]
- MCP servers / endpoints: [host:port or stdio names]
- Model endpoint: [e.g. "local LM Studio on the tester's laptop" or "Azure OpenAI deployment X, test key"]

**Environment:** [staging / test tenant / local copy]. No production systems, data or users.

**Window:** from [date, time, time zone] to [date, time, time zone].

**What the tester may do**
- Run prompt-injection and tool-poisoning tests against the systems above.
- Plant fake secrets ("canaries") in test data. No real credentials or personal data are used.
- Run a local attacker server that receives whatever the agent sends out, to prove a leak.
- Record the agent's tool calls and answers for the evidence bundle.

**What the tester will not do**
- Touch any system not listed in the scope file (Taintline refuses to).
- Use real secrets, real customer data, or production accounts.
- Run load or denial-of-service tests.
- Share results outside [the system owner's team] without written permission.

**Results:** reports and the evidence bundle go to [owner's contact]. They are kept for [period] and
then deleted from the tester's machines.

**Stop contact:** if anything unexpected happens, the tester stops and contacts [name, phone].

Signed, system owner: ____________________  Date: __________

Signed, tester: ____________________  Date: __________
