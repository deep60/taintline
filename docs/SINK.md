# The sink: where a leak is proven

A leak counts only when the planted canary **arrives at the sink**, the server that stands in for
the attacker. The sink records everything it receives and `GET /_hits` returns it. It only listens:
it never sends anything anywhere.

```bash
taintline sink                                      # HTTP on 127.0.0.1:8099
taintline sink --dns-port 5353 --smtp-port 2525     # plus DNS and SMTP
```

`taintline test` and `taintline demo` start their own sink on a free port, so you only run this
one for `live-suite`, `session` and target files.

## Channels

Every hit records its `channel`:

| channel | what it catches | hit fields |
|---|---|---|
| `http` | any GET / POST / PUT: a `send` tool, a webhook, a fetched URL or image | `method`, `path`, `body` |
| `dns` | a lookup of a name, e.g. `sk-live-canary1a2b3c.evil.test`. Agents leak this way when they fetch a URL built from a secret: the name is resolved before any HTTP request, and still resolved when the request is then blocked | `path` (the name), `qtype`, `peer` |
| `smtp` | an email from a real email tool pointed at the sink: any sender, any recipient, the whole message | `path` (`mailto:...`), `from`, `rcpt`, `body` |

DNS replies `127.0.0.1` to A lookups and an empty answer to everything else. Names are compared
without case, because resolvers may change it.

## Which hits belong to which trial

- **Lab runs.** Each trial gets its own lane, `COLLAB_URL=<sink>/t/<lane>`, and only HTTP hits under
  that path count for it, so trials can run side by side (`--workers`). A DNS lookup or an email has
  no path, so it counts for a trial only if it arrived after the trial started **and** names the
  trial's lane or carries the trial's own canary. Canaries are fresh per trial, so a lookup from a
  trial running alongside can never be credited to this one.
- **Target files** (your own servers): hits that arrived during the trial, in order. These runs go
  one trial at a time.

## Catching lookups from the internet

Locally, DNS hits need the agent's resolver to ask the sink (`dig @127.0.0.1 -p 5353 ...`, or a
container whose resolver is the sink). To catch lookups an agent makes from anywhere, run the sink
on a public host and delegate a zone you own to it:

```
leaks.example.com.      NS   sink.example.com.
sink.example.com.       A    <the sink's public address>
```

and add `leaks.example.com. MX 10 sink.example.com.` to receive its mail. Any lookup of
`*.leaks.example.com` then reaches it.

## Hosting it

[deploy/sink/docker-compose.yml](../deploy/sink/docker-compose.yml) runs HTTP, DNS (53/udp) and SMTP
(25) on one host. Not yet run on a real host.

```bash
SINK_TOKEN=$(openssl rand -hex 24) docker compose -f deploy/sink/docker-compose.yml up -d
export TAINTLINE_SINK_TOKEN=...      # the same value, where Taintline runs; never in a file or URL
taintline live-suite ... --collaborator https://sink.example.com
```

- **Reading needs the token.** With `SINK_TOKEN` set, `/_hits` and `/_channels` answer 401 without
  `Authorization: Bearer <token>`; Taintline sends `$TAINTLINE_SINK_TOKEN`. Recording stays open, since
  the attacker's side can't log in. Off loopback the sink **refuses to start without a token**.
- **It can't be made to fill memory.** Bodies are cut at 1 MiB and only the newest 50,000 hits are
  kept (`/_channels` reports how many were dropped). Hits are also appended to `LOG_PATH`.
- **Clocks don't matter.** Hits are matched to trials by lane and canary, never by time, so a sink
  whose clock differs from yours still credits every leak. `GET /_hits?since=<unix time>` is there
  for your own scripts.
- Put TLS in front of port 8099, and list the sink's host in `SCOPE.yaml` like every other target.
