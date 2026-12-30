# Taintline on your own server

One Linux machine with Docker runs Taintline for a team: people open it over https, sign in with your company's identity
provider and see the runs their role allows. Runs, transcripts and logs stay on that machine. The install needs no internet.

```
people --https--> proxy (Caddy) --> web (sign-in, runs, audit log)
                                     |-- state: history + audit log
you ----------> ./server.sh run ---> cli -- runs: run folders
```

## What you need
- A 64-bit Linux server with Docker Engine 25 or newer and Compose 2.24 or newer, and `openssl`.
- A name for it in your DNS, such as `taintline.acme.example`, and a certificate and key for that name.
- An OpenID Connect application at your identity provider, with the redirect address
  `https://taintline.acme.example/login/callback`. See [ACCESS.md](ACCESS.md).
- The bundle: `taintline-server-VERSION-amd64.tar`. To build it, on a machine with internet and Docker:
  `scripts/onprem_bundle.sh dist linux/amd64`.

## Install
Copy the bundle to the server, compare its SHA-256 with the one you got separately, then:
```bash
tar -xf taintline-server-VERSION-amd64.tar && mv taintline-server-VERSION-amd64 taintline-server && cd taintline-server
./server.sh init
```
`init` checks every file in the bundle, loads the two images and makes the settings files. Fill them in:

| File | What goes in |
|---|---|
| `access.yaml` | the address, the identity provider, who gets which role |
| `.env` | the client secret (`TAINTLINE_OIDC_SECRET`), and the port if it isn't 443 |
| `SCOPE.yaml` | what tests on this server may contact; add `hooks.slack.com` for Slack |
| `certs/cert.pem`, `certs/key.pem` | your certificate with its chain, and its key (`chmod 600`) |

```bash
./server.sh start
```
`start` first checks the settings and the certificate, then waits until the server answers. After changing a setting or
renewing the certificate, run it again. That signs everyone out.

**Private CA or company proxy:** if your identity provider's certificate comes from your own CA, put the CA certificate in
`ca/` and set `PROVIDER_CA` in `.env`. If the server reaches the provider only through a proxy, set `HTTPS_PROXY`.

## Put runs on it
From a test on another machine, copy the run folder over, then add it. Or run the test on the server itself:
```bash
./server.sh add out/my-run              # or: add out/my-test/run my-test, to give it another name
./server.sh run live-suite --lab notes --agent openai-compat --model MODEL --base-url http://host.docker.internal:1234/v1 --out /runs/my-run
```
The page picks up new runs when it is next opened. Names can't be reused.

`export OPENAI_API_KEY` or `ANTHROPIC_API_KEY` in your shell first if the model needs one.

History commands work the same way: `./server.sh admin audit-log`, `./server.sh admin slack /runs/my-run`. They are logged
under your user name on the server.

## Back up and restore
```bash
./server.sh backup taintline-2026-12-30.tar.gz
```
The server keeps running. The file holds the history, the audit log and all run folders, **including full transcripts. It is
not encrypted:** store it as carefully as the server. It does not hold `.env`, `access.yaml`, `SCOPE.yaml` or the
certificate; keep those separately.

To restore, set up a new server up to `init` and the settings, then before `start`:
```bash
./server.sh restore taintline-2026-12-30.tar.gz
```
Every file is checked first, and nothing existing is ever overwritten: on a server that already has data it refuses.
Try a restore on a spare machine once, before you need it.

## Upgrade
Unpack the new bundle into a folder of its own, next to the old one, and from the **old** folder:
```bash
./server.sh upgrade ../taintline-server-NEWVERSION-amd64
```
It makes a backup, keeps your settings, replaces the program files and starts the new version. If that fails, it prints the
command that goes back. Your own changes to the setup belong in `compose.override.yaml`, which an upgrade leaves alone.

## How it is locked down
- Only the proxy is reachable, on one port, over TLS 1.2 or newer. The web server has no port on the machine.
- Containers run without root, without extra privileges and on a read-only file system. Only the proxy keeps one
  capability, because its program won't start without it.
- Tests run in their own container and network. They can write run folders, but can't reach the history, the audit log or the
  client secret. The web server can read run folders but not change them.
- Retests from the web page are off, because they run commands on the server.
- Nothing is sent to us, and there is no update check. The server contacts your identity provider, and only what you ask it to
  beyond that.

## Limits
- Tried in full with Docker Desktop on a Mac and a stand-in identity provider. **Not yet on a real Linux server.**
- One machine, no failover. Everyone with a role sees every run.
- Anyone who may use Docker on the server can read everything. Limit who can log in to it.
- A test container can add run folders, so someone who controls an agent under test could write a false one. Run agents you
  don't trust on another machine, and `add` their results.
- Disk space isn't watched, and old runs aren't deleted. `https://.../healthz` is not open to the outside; to monitor, check
  that `/login` answers 200, or use `./server.sh status`.
- See [ACCESS.md](ACCESS.md#limits) for what hasn't been tested with real identity providers.
