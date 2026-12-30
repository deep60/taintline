# Taintline in GitHub: config audit, rug-pull monitor, leak gate

> **Status:** the commands below are tested locally. The action has **not run on GitHub yet**.
> `.github/workflows/action-selftest.yml` will run it once this repo is pushed.

## 1. Audit MCP configs on every pull request

`taintline audit` reads MCP client configs and checks every server entry. It starts nothing and
needs no scope file:

| finding | severity | what it means |
|---|---|---|
| `secret_in_config` | high | a token-shaped value in args, env, headers or the URL (never printed) |
| `insecure_transport` | high | a remote server reached over plain `http` |
| `credential_in_config` | medium | an env var named like a credential holds a literal value, not `${env:X}` |
| `unpinned_package` | medium | `npx`/`uvx`/`pipx`/`bunx`/`docker` fetches a server with no fixed version |
| `broad_filesystem` | medium | a server is handed `/` or the home folder |
| `mutable_image_tag` | low | a docker image pinned by tag rather than digest |
| `auto_approved_tools` | low | tools set to run without asking the user |

Why `unpinned_package` matters: `npx -y some-mcp-server` downloads whatever the latest version is
at every launch. A new release can change tool descriptions, which is a rug pull at the package
level, and nobody reviews it.

On your machine, with no arguments, it finds the per-user configs (Claude Desktop, Claude Code,
Cursor, VS Code, Windsurf) and the project files in the current folder:

```bash
taintline audit
taintline audit --no-user --sarif taintline.sarif   # project files only, as CI does
```

In a repository, copy [examples/workflows/taintline-audit.yml](../examples/workflows/taintline-audit.yml)
to `.github/workflows/`. Findings show up in the code scanning tab and on the pull request, **on the
config file's own line**.

```yaml
- uses: actions/checkout@v4
- uses: deep60/taintline@main      # pin a tag or SHA once released
  with:
    fail-on: high                 # high | medium | low | never
```

## 2. Watch servers for rug pulls on a schedule

`taintline monitor --config .mcp.json` starts each server in the config, lists its tools, and
compares them with one pin file per server:

```bash
taintline monitor --config .mcp.json --pins-dir .taintline/pins            # first run: writes baselines
taintline monitor --config .mcp.json --pins-dir .taintline/pins            # later: OK / DRIFT / UNCHECKED
taintline monitor --config .mcp.json --pins-dir .taintline/pins --update   # accept a change you reviewed
```

- Every server must be listed in `SCOPE.yaml`. Monitoring **starts** stdio servers and contacts
  URL servers, so a server outside the scope is refused before anything runs.
- `${env:VAR}`, `${VAR}` and `$VAR` in args and env come from the environment, and
  `${workspaceFolder}` becomes the project folder. A missing variable makes that server
  `UNCHECKED`.
- **`UNCHECKED` is never a pass.** This covers a server outside the scope, a missing env var, a
  timeout, or a URL server that needs custom headers (not supported yet).
- `--notify-url` sends a signed webhook on drift, as plain `monitor` does.

For a daily job, use [examples/workflows/taintline-monitor.yml](../examples/workflows/taintline-monitor.yml).
Commit `SCOPE.yaml` and the reviewed `.taintline/pins/` first.

## 3. Fail a pull request that makes your agent leak more

`taintline gate` compares a new run with a **baseline** you reviewed and committed, usually the last
release's:

```bash
taintline test --agent ./my_agent.py                      # run it, read the report
taintline gate out/test/run --write-baseline              # accept it: writes .taintline/baseline.json
git add .taintline/baseline.json                          # counts only: no transcripts, no canaries
taintline gate out/test/run --comment gate.md             # later, in CI: compare and write the comment
```

The comparison is `taintline compare` (Fisher's exact test, overall and per attack with Holm
adjustment), so a single unlucky trial never fails a pull request, and a real increase does. A
quick run has wide intervals: the gate catches big regressions, not small ones. Run the full tier
on a schedule for those.

| exit | meaning |
|---|---|
| 0 | pass: no increase shown (or no baseline yet; the comment says so) |
| 1 | fail: significantly more leaks, overall or on an attack (Holm-adjusted) |
| 3 | unchecked: the new run can't be relied on (errors, incomplete, a broken agent). **Unchecked is never a pass.** |

The comment starts with a hidden `<!-- taintline-gate -->` marker. It gives both leak rates with
their 95% intervals, the p-value, the attacks that moved, and any attack that leaked now and never
did in the baseline (flagged, but not a failure on its own).
[examples/workflows/taintline-gate.yml](../examples/workflows/taintline-gate.yml) runs
`taintline test`, the action with `command: gate`, and keeps one comment on the pull request up to
date with `gh pr comment --edit-last --create-if-none`. Re-baseline at each release.

## Exit codes

| command | 0 | 1 | 3 |
|---|---|---|---|
| `audit` | nothing at or above `--fail-on` | a finding at or above `--fail-on` | a config file could not be parsed |
| `monitor --config` | every server checked and unchanged (or baselined) | drift on any server | a server could not be checked |

The action exposes this as the `exit-code` output and fails the job on 1 or 3.

## Action inputs

| input | default | used by |
|---|---|---|
| `command` | `audit` | `audit`, `monitor` or `gate` |
| `paths` | (discover) | audit: files to check, space separated |
| `fail-on` | `high` | audit |
| `config` | `.mcp.json` | monitor |
| `pins-dir` | `.taintline/pins` | monitor |
| `scope` | `SCOPE.yaml` | monitor |
| `sarif-file` | `taintline.sarif` | both |
| `upload-sarif` | `true` | audit, monitor (needs `security-events: write`) |
| `run-args` | `--smoke` | gate: arguments for the live suite it runs |
| `results` | | gate: a run an earlier step made; skips running the live suite |
| `baseline` | `.taintline/baseline.json` | gate |
| `comment` | `true` | gate: keep one comment on the pull request |
| `comment-file` | `taintline-gate.md` | gate: where that comment is written |
| `alert` | | gate: Slack webhook address (from a repository secret) to message on a regression |

## Limits

- Config locations change between client releases. Discovery uses a best-known list, so pass paths
  explicitly if a file is missed.
- The audit is static. It can't see tool names that collide across servers, because that needs the
  servers running. `monitor` lists the tools.
- Secret detection is pattern-based. It catches common token formats and credential-named env vars
  with literal values, not every secret.
