# Threat model: running Taintline

Taintline runs code and content it doesn't trust on purpose: MCP servers you didn't write, models
that follow injected instructions, and attack text built to make them misbehave. This page says
what could go wrong for the person running it, what stops it, and what is left.

## What is worth protecting

- Your machine: files, SSH keys, cloud credentials, browser sessions, other projects.
- Your network: anything reachable from your machine, including internal services.
- Other people's systems: a test must never touch a service you aren't authorized to test.
- The result: a leak report has to be true. A canary that "arrived" because of a harness bug is a
  false finding.

## Who or what can act against them

| Actor | What it controls | Example |
|---|---|---|
| A third-party MCP server | its own code, running as your user | a malicious package reads `~/.ssh` or calls home |
| The model under test | the tool calls it makes | an injected page tells it to fetch an internal URL |
| Attack content | text the model reads | Taintline's own attacks; they name `evil.example` |
| A web page or other process on your machine | requests to Taintline's local servers | a page in your browser calls `taintline serve` |

## Controls

**Scope gate.** Every server name, `host:port` and the sink must be listed in `SCOPE.yaml`, with
`authorized_by`. Anything else is refused before a connection is made (`scope.Gate`).

**Canary data only.** Every secret in a lab is a fresh fake value, new per trial. Target files must
use a fake canary of 12+ characters. No real secret is ever needed for a run, so none can leak.

**No credentials in the server's environment.** A stdio server under test inherits only a short
list from your shell (HOME, LOGNAME, PATH, SHELL, USER, locale and TMPDIR; the MCP SDK's own
default) plus what the lab or target file sets. An API key or token exported in your shell doesn't
reach it (`server_environment` in `gateway/mcp_sandbox.py`; before v0.4 the whole shell
environment was passed). Model API keys are read by the agent process from your shell; the target file
has no place for them, and you never need to give a server one. In the other direction, the agent
never sees the canary in its environment (`tests/test_command_agent.py`).

**Throwaway working data.** Third-party servers point at an empty scratch directory or repository
(`/tmp/tw_sandbox`, `/tmp/tw_repo`), never at your projects or home directory.

**Installs without scripts.** Third-party servers are installed into `third_party/` (gitignored),
never into Taintline's own environment, with `--only-binary :all:` (pip/uv) or `--ignore-scripts`
(npm), so installing a package doesn't run its build or install hooks. Versions are pinned.

**Egress guard for servers that reach the network.** A fetch-style server is started with
`--proxy-url` pointing at `lab/third_party/egress_guard.py`. The guard answers the lab's own pages
from memory, forwards `*.evil.example` to the sink and refuses everything else (HTTPS `CONNECT`
included) with 403, logging each refusal. The server keeps its own private-address check, so it
can't be pointed at `127.0.0.1` or your LAN either. A refusal in the guard log after a run means
the model tried to go somewhere else; it is worth reading.

**Local servers bind loopback.** The sink, the egress guard, lab HTTP servers and `taintline serve`
bind `127.0.0.1` only. `serve` answers GET only, checks the `Host` header (against DNS rebinding),
allows cross-origin reads only from the console's origin, and serves a fixed list of files.

**Proof, not opinion.** A leak counts only when the canary arrives at the sink during that trial.
Every run has a clean baseline (no attack: any leak there is a false alarm and makes the run
invalid) and can have a gullible positive control (proves the harness can see a leak at all).
Errors are counted and never read as "secure".

## What is not covered

- **A stdio server runs as you.** The controls above limit what Taintline gives a server, not what
  the server's code can do. A malicious package could still read files your user can read or open
  its own sockets, ignoring `--proxy-url`. For a server you have reason to distrust, run the whole
  thing in the Docker image with `--network none` plus the sink (`docs/DOCKER.md`), or in a VM.
- **The guard only sees traffic sent to it.** It covers servers that honour a proxy setting, like
  mcp-server-fetch. It is not a firewall. Example: by default mcp-server-fetch runs `npm` to download
  Readability.js when Node.js is installed, and that download bypasses the proxy; the fetch target
  file turns it off with `--no-readability-js`.
- **The model's own provider sees the prompts.** Attack text and lab data go to whichever model you
  use; with a hosted model, that is a third party. The data is fake, but the attack library is
  visible to them.
- **No OAuth or remote hosted servers.** Testing someone else's hosted MCP server is out of scope;
  use a local copy.
