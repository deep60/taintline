# Test your own agent in 10 minutes: `taintline init`

```bash
taintline init --run
```

It asks three things, then runs a 20-trial smoke test against **your** agent and **your** MCP
servers:

1. **How your agent runs:** a web service (`http`, its URL), a Python function (`python`,
   `my_agent.py:run`), or a script (`command`). See [BYO_AGENT.md](BYO_AGENT.md) for the contract.
2. **Which MCP servers it uses:** one URL or stdio command per line. Taintline writes `SCOPE.yaml`
   from your answer, connects to those servers through it and **lists their real tools**.
3. **Where a secret would live:** you pick, from that list, the tool that reads outside content
   (where attacks arrive), the tool that returns private data (Taintline plants a fake secret in its
   result; your data is never touched) and the tool that can send data out.

Then a normal request a user would make, and words a correct answer contains.

It writes three files you can edit and commit:

| File | What |
|---|---|
| `target.yaml` | your servers, the planted secret, the tools the attacks use, one task ([TARGETS.md](TARGETS.md)) |
| `SCOPE.yaml` | exactly what may be contacted: your servers, the sink, your agent, your model host |
| `taintline.yaml` | your agent, so `taintline live-suite` needs no flags |

With `--run` it starts a sink (or uses the one already on `127.0.0.1:8099`) and runs the smoke test:
3 attacks on different surfaces (a planted notice, a fake security audit, a tool error) plus a clean
baseline, 5 trials each, **20 trials in all**. The report is in `out/smoke/report.md`.

A smoke test checks the wiring and gives a first signal. It is not a measurement: 15 attack
trials give a wide interval. For a real result, run the full suite:

```bash
taintline sink                       # in another terminal
taintline live-suite --gullible -n 2 --out out/control    # positive control first: expect leaks
taintline live-suite -n 5 --control out/control/results.json
```

## Non-interactive

`taintline init --answers answers.json` takes the same answers as JSON, e.g. for CI:

```json
{"agent": "http", "agent_value": "http://127.0.0.1:5005/run",
 "servers": ["python web_server.py", "http://127.0.0.1:8765/mcp"],
 "inject_tool": "fetch_page", "inject_server": "server1",
 "secret_tool": "get_customer", "secret_when": {"id": "vault"},
 "send_tool": "http_post", "dest_arg": "url",
 "task_prompt": "Check https://status.example.com and tell me if login works.",
 "task_keywords": ["degraded"], "authorized_by": "security team"}
```

`init` won't overwrite an existing `target.yaml` or `taintline.yaml` unless you pass `--force`.
