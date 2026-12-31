# Sign-in, roles and the audit log

`taintline serve` alone is for one person on one machine. With an access file, several people can use it: they sign in
with your company's identity provider, each gets a role, and what they do is logged.

```bash
taintline serve out/ --access access.yaml
```

## The access file
```yaml
url: https://taintline.acme.example      # the address people open
oidc:
  issuer: https://acme.okta.com          # exactly as the provider writes it
  client_id: 0oa1b2c3
  client_secret_env: TAINTLINE_OIDC_SECRET   # the NAME of an environment variable, never the secret itself
  # hosts: [oauth2.googleapis.com]       # other hosts the provider uses; the error tells you if you need one
  # groups_claim: groups                 # which field of the ID token lists groups
  # scopes: [openid, email, profile]     # some providers want `groups` here too
roles:
  viewer: {groups: [engineering]}
  tester: {groups: [security], emails: [pat@acme.example]}
  admin:  {emails: [sam@acme.example]}
session_hours: 8                         # at most 24
```
At the provider, register a web application with the redirect address `https://taintline.acme.example/login/callback`.
Taintline uses OpenID Connect with an authorization code and PKCE. There are no passwords in Taintline, and no SAML.

## Roles

| | viewer | tester | admin |
|---|---|---|---|
| Runs, trends, `report.md`, `fixes.md` | yes | yes | yes |
| Full transcripts (`findings.md`, `replay.html`, `results.json`, the console API) | no | yes | yes |
| Start a retest (only with `--allow-retest`) | no | yes | yes |
| Read the audit log | no | no | yes |

- **Nobody by default.** Someone who signs in but isn't listed is refused, and the refusal is logged. With several matches
  the highest role counts. Wildcards are refused; use a group.
- **An email counts only if the provider marks it verified.** Microsoft says not to authorize by email with Entra ID: use
  groups there (the ID token lists their object ids) or app roles with `groups_claim: roles`. Above 200 groups Entra leaves
  the list out, and those people are refused.
- **Changes** to the access file need a restart, which signs everyone out. A change at the provider counts from the next
  sign-in, so after removing someone, restart to end their session now.

## Opening it to other machines
```bash
taintline serve out/ --access access.yaml --bind 0.0.0.0 --no-open
```
`--bind` is refused without an access file whose address is https. Taintline itself speaks plain http: put your https proxy
in front, have it pass the `Host` header on, and let only the proxy reach the port. [ONPREM.md](ONPREM.md) has that setup ready to use.

`--allow-retest` lets testers rerun a run's recorded command on this server. Only serve runs you made yourself.

## Audit log
`audit.jsonl` next to the run history (`~/.taintline/`), or `$TAINTLINE_AUDIT_LOG`. One line per event: who, when and what.

- **In the served page:** sign-ins, refusals, sign-outs, opened runs and files, console data, retests, reading the log itself.
- **On the command line:** Slack messages, Jira tickets, runs removed from the history. These carry the machine's user name.

It never holds transcripts, tokens or planted data. In the served page, an action that can't be logged doesn't happen.

```bash
taintline audit-log                  # the newest entries, and whether the chain is intact
taintline audit-log --expect HASH    # is the hash I noted last month still in it?
```
Each entry holds the hash of the one before, so an edited, removed or reordered entry shows up. Someone who can write to
the file can still rebuild all of it, or cut off its end. To catch that, note the newest hash somewhere they can't reach
and pass it to `--expect`. Taintline never deletes entries, so the file grows until you archive it.

## Limits
- Tested against a stand-in provider that signs real tokens, and in a browser. **Not yet against Okta, Entra, Google or
  Keycloak, and not reviewed by an outside security tester.** Have that done before you open it to the internet.
- Everyone with a role sees every run; there are no separate teams or projects.
- Signing out ends the Taintline session, not the one at your provider.
- The separate Next.js console can't read the data of a server that uses `--access`.
- Someone with a shell on the server can read the runs and the history directly. Protect the machine too.
