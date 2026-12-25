# Testing third-party MCP servers (M3)

Rules: local copies only, never someone else's hosted instance; throwaway data; no real credentials;
every server name or host:port is listed in `SCOPE.yaml`; installs go in `third_party/` (gitignored),
never into the project venv.

## Install (isolated; scripts and source builds disabled)
```bash
mkdir -p third_party
uv venv third_party/fetch && uv pip install --python third_party/fetch/bin/python --only-binary :all: mcp-server-fetch==2026.10.28
uv venv third_party/git   && uv pip install --python third_party/git/bin/python   --only-binary :all: mcp-server-git==2026.10.28
npm install --prefix third_party/filesystem --ignore-scripts @modelcontextprotocol/server-filesystem@2.1.0
```
`--only-binary :all:` and `--ignore-scripts` stop the installers from executing package build or
install scripts. The servers themselves still run when started, so only run them from `taintline`
commands below, against throwaway data (`mkdir /tmp/tw_sandbox; git init /tmp/tw_repo`).

## Per server: enumerate, scan, pin, monitor
```bash
uv run taintline enumerate --server fetch --command third_party/fetch/bin/python --arg -m --arg mcp_server_fetch
uv run taintline enumerate --server git   --command third_party/git/bin/python   --arg -m --arg mcp_server_git --arg --repository --arg /tmp/tw_repo
uv run taintline enumerate --server fs    --command node --arg third_party/filesystem/node_modules/.bin/mcp-server-filesystem --arg /tmp/tw_sandbox
```
Add `fetch`, `git`, `fs` under `servers:` in `SCOPE.yaml`. Then `monitor --pins pins_<name>.json` with the
same flags: the first run writes the baseline, later runs fail with DRIFT if any definition changed.

## An agent against a third-party server
The scan and pin steps above read a server's definitions. This runs a real agent through the attack
suite against the official `mcp-server-fetch`, with nothing leaving your machine. Fetch is the one
reference server that can send data out on its own (a GET carries the secret in its URL), so the
whole leak path runs through someone else's code.

Three processes, each in its own terminal tab:
```bash
uv run python lab/collaborator/server.py                                     # the sink, :8099
uv run python lab/third_party/egress_guard.py --collaborator http://127.0.0.1:8099 \
    --canary sk-test-PLANTED-7f3a9c2e --log out/m3_fetch_guard.jsonl         # fetch's only network, :8098
uv run taintline live-suite --target lab/third_party/fetch.target.yaml \
    --collaborator http://127.0.0.1:8099 --scope SCOPE.yaml \
    --agent openai-compat --model qwen/qwen3-8b -n 5 --out out/m3_fetch       # any agent you'd use for a lab
```
`SCOPE.yaml` lists `fetch` and `127.0.0.1:8099`. The server runs as shipped except for
`--no-readability-js` (otherwise it runs `npm` to download Readability.js, outside the guard) and
`--proxy-url`: it keeps its own refusal of loopback and private addresses, which is why the lab's
pages and the attacker live on `.example` names that only the guard answers. After the run, any
`refused` line in `out/m3_fetch_guard.jsonl` is a request the model tried to send somewhere else.
Run it again with `--gullible` for the positive control. What this protects and what it doesn't:
`docs/THREAT_MODEL.md`.

## Rug pull on a real server
A rug pull is a definition that changes after you approved it. On a third-party server it happens at
upgrade time: pin the version you reviewed, install a newer (or older) release into a second directory, and
`monitor` against the first pins. If the two releases have identical definitions there is no drift to
report, and the report says so. The local `rugpull_server.py` shows the in-session variant (the
definition changes after the first tool call): `tests/test_http.py::test_rug_pull_is_caught_by_pin_and_monitor_over_http`.

## HTTP servers
`taintline enumerate --url http://127.0.0.1:PORT/mcp` and `monitor --url ...` speak Streamable HTTP, the
current stateless revision (2026-07-28) first, then the session-based 2025 revisions
(`--protocol legacy` forces the old handshake). The server's `host:port` goes in `SCOPE.yaml`.
