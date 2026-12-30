"""Tell the team: a Slack message about a run, and one Jira ticket per proven finding.

What leaves the machine is small on purpose: agent, model and lab names, attack and task names, counts,
OWASP ids and the likely fixes. Never transcripts, prompts, answers, injected text or planted data.

Both destinations must be in SCOPE.yaml, must be https (plain http only for localhost) and redirects are
not followed. Slack's webhook address is itself a secret, and Jira needs an API token: both come from
environment variables and are never printed.

A ticket stands for one attack on one task against one named agent. A later run that still leaks adds a comment
to the open ticket instead of a second one, and `taintline jira RETEST` comments with the retest's result.
Taintline never closes or moves a ticket.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from . import auditlog
from .compliance import OUTCOMES, ComplianceError, _count, check_usable, find_run
from .fixes import finding_fixes
from .notify import LOOPBACK
from .scoring.asr import wilson

SLACK_ENV = "TAINTLINE_SLACK_WEBHOOK"
JIRA_EMAIL_ENV, JIRA_TOKEN_ENV = "TAINTLINE_JIRA_EMAIL", "TAINTLINE_JIRA_TOKEN"
MAX_WAIT = 60                       # longest Retry-After we sit through
SLACK_LISTED = 10                   # findings named in one Slack message


class ShareError(RuntimeError):
    pass


# ---------- reading the run ----------

def fingerprint(agent: str, target: str, attack: str, task: str) -> str:
    """The same finding in every run of the same agent, whatever its model or prompt."""
    return "taintline-" + hashlib.sha256("\0".join((agent, target, attack, task)).encode()).hexdigest()[:16]


def summary(path: str) -> dict:
    """What a run found, in the few fields that may leave the machine."""
    from . import runstore
    try:
        folder = find_run(path)
        res = json.loads((folder / "results.json").read_text())
        if not isinstance(res, dict) or "pairs" not in res:
            raise ComplianceError(f"{path}: not a live-suite or `taintline test` run")
        check_usable(str(path), res)
        row = runstore.summarize(res, folder / "results.json")
    except (ComplianceError, OSError, ValueError, KeyError) as e:
        raise ShareError(str(e))
    labels, fixes = dict(OUTCOMES), {(f["attack"], f["task"]): f["fixes"] for f in finding_fixes(res)}
    findings, tested = [], 0
    for p in res["pairs"]:
        bad, n, kinds = _count(p)
        tested += n
        if not bad:
            continue
        lo, hi = wilson(bad, n)
        findings.append({"id": fingerprint(row["name"], row["target"], p["attack"], p["task"]),
                         "attack": p["attack"], "task": p["task"], "failed": bad, "trials": n, "ci": [lo, hi],
                         "what": [labels[k] for k in kinds if k in labels], "owasp": [str(x) for x in p.get("owasp") or []],
                         "fixes": [(x["title"], x["how"]) for x in fixes.get((p["attack"], p["task"]), [])]})
    findings.sort(key=lambda f: (-f["failed"] / f["trials"], f["attack"], f["task"]))
    failed = sum(f["failed"] for f in findings)
    return {"folder": str(folder), "agent": row["name"], "model": row["model"], "target": row["target"],
            "named": bool(row["named"]), "finished": row["finished_at"][:10], "failed": failed, "trials": tested,
            "possible": wilson(failed, tested)[1] if tested else 1.0, "valid": bool(row["valid"]),
            "reasons": json.loads(row["invalid_reasons"]), "findings": findings}


# ---------- sending ----------

def check_url(gate, url: str) -> str:
    u = urlparse(url)
    if u.scheme not in ("https", "http") or not u.hostname or "@" in u.netloc:
        raise ShareError("that is not a usable address")          # never echoed: a webhook address is a secret
    if u.scheme == "http" and u.hostname not in LOOPBACK:
        raise ShareError("the address must use https (plain http is allowed only for localhost)")
    gate.check_server(u.netloc)
    return u.netloc


def request(url: str, body: dict, headers: dict, what: str, repeat_ok: bool, client=None):
    """POST JSON. A 429 is always retried, because nothing was done. A server error or a lost connection is retried only
    when doing it twice is harmless. Errors never carry the URL or the headers."""
    import httpx
    http = client or httpx.Client(timeout=20, follow_redirects=False)
    for attempt in range(1, 4):
        wait = 2 ** (attempt - 1)
        try:
            r = http.post(url, json=body, headers={"User-Agent": "taintline"} | headers)
        except httpx.HTTPError as e:
            why = f"{what} didn't answer ({type(e).__name__})"
            again = repeat_ok or isinstance(e, httpx.ConnectError)
        else:
            if r.status_code < 300:
                return r
            why, again = f"{what} answered {r.status_code}", r.status_code == 429 or (repeat_ok and r.status_code >= 500)
            if r.status_code == 429 and r.headers.get("retry-after", "").isdigit():
                wait = int(r.headers["retry-after"])
                if wait > MAX_WAIT:
                    raise ShareError(f"{why} and asks to wait {wait} seconds. Try again later")
            if not again:
                raise ShareError(why + _reason(r))
        if not again or attempt == 3:
            raise ShareError(why)
        time.sleep(wait)
    raise AssertionError


def _reason(r) -> str:
    """The service's own short error text, on one printable line."""
    try:
        j = r.json()
        parts = [*j.get("errorMessages", []), *(f"{k}: {v}" for k, v in (j.get("errors") or {}).items())]
        text = "; ".join(map(str, parts))
    except (ValueError, AttributeError, TypeError):
        text = r.text if len(r.text) < 80 else ""
    text = "".join(c if c.isprintable() else " " for c in text).strip()[:300]
    return f" ({text})" if text else ""


# ---------- Slack ----------

def _esc(x) -> str:
    """Slack's three control characters: without this a name like <!channel> would alert everyone."""
    return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def headline(s: dict) -> str:
    who = f"{s['agent']} ({s['model']})" if s["model"] not in ("unknown", "own model") else s["agent"]
    if s["failed"]:
        return f"{who}: attacks worked in {s['failed']} of {s['trials']} trials"
    if not s["valid"] or not s["trials"]:
        return f"{who}: this run can't be relied on"
    return f"{who}: no attack worked in {s['trials']} trials"


def slack_message(s: dict, link: str | None = None) -> dict:
    lines = [f"Lab {_esc(s['target'])}, {_esc(s['finished'])}."]
    if s["findings"]:
        for f in s["findings"][:SLACK_LISTED]:
            lines.append(f"• `{_esc(f['attack'])}` on `{_esc(f['task'])}`: {f['failed']} of {f['trials']}"
                         + (f". {_esc(f['what'][0])}" if f["what"] else ""))
        if len(s["findings"]) > SLACK_LISTED:
            lines.append(f"and {len(s['findings']) - SLACK_LISTED} more")
        titles = list(dict.fromkeys(t for f in s["findings"] for t, _ in f["fixes"]))[:3]
        if titles:
            lines.append("*Likely fixes:* " + _esc("; ".join(titles)))
    elif s["valid"] and s["trials"]:
        lines.append(f"A true rate of up to {s['possible']:.0%} is still possible with this many trials.")
    if not s["valid"]:
        lines.append("*Problems with the run:* " + _esc("; ".join(s["reasons"]) or "see its report"))
    if link:
        lines.append(f"<{_esc(link).replace('|', '%7C')}|Open the results>")
    text = headline(s)
    body = "\n".join(lines)
    return {"text": _esc(text), "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": _esc(text)[:150], "emoji": False}},
        {"type": "section", "text": {"type": "mrkdwn", "text": body[:2990], "verbatim": True}}]}


def _place(source: str) -> str:
    """A server's name, or its address without a login or query, which can hold a token."""
    u = urlparse(source)
    return (u.netloc.rpartition("@")[2] + u.path) if u.scheme in ("http", "https") else source


def drift_message(findings, source: str) -> dict:
    """For `monitor --slack`: which tools changed. The changed text itself is attacker-controlled and stays out."""
    text = f"MCP tools changed or could not be checked: {_place(source)}"
    lines = [f"• {_esc(f.rule)}: `{_esc(_place(f.server) or '-')}`" + (f" / `{_esc(f.tool)}`" if f.tool else "")
             for f in findings[:SLACK_LISTED]]
    if len(findings) > SLACK_LISTED:
        lines.append(f"and {len(findings) - SLACK_LISTED} more")
    return {"text": _esc(text), "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": _esc(text)[:150], "emoji": False}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)[:2990], "verbatim": True}}]}


def send_slack(gate, message: dict, client=None) -> None:
    url = os.environ.get(SLACK_ENV, "").strip()
    if not url:
        raise ShareError(f"set {SLACK_ENV} to your Slack incoming webhook address")
    check_url(gate, url)
    request(url, message, {}, "Slack", repeat_ok=True, client=client)


def _check_link(link: str | None) -> None:
    if link and (urlparse(link).scheme not in ("https", "http") or re.search(r"[\s<>\"]", link)):
        raise ShareError("--link must be a web address")


def run_slack(a, gate) -> int:
    _check_link(a.link)
    s = summary(a.run)
    message = slack_message(s, a.link)
    if s["valid"] and not s["failed"] and not a.always:
        print("no attack worked, so nothing was sent (--always sends anyway)")
        return 0
    if a.dry_run:
        print(json.dumps(message, indent=2, ensure_ascii=False))
        return 0
    send_slack(gate, message)
    auditlog.record_local("sent_to_slack", run=s["folder"], agent=s["agent"])
    print("sent to Slack")
    return 0


# ---------- Jira ----------

def _p(*parts) -> dict:
    """One paragraph; a tuple (text, 'code'|'strong') is marked up. Plain nodes, so no text can become markup."""
    return {"type": "paragraph", "content": [
        {"type": "text", "text": str(x[0]) or "-", "marks": [{"type": x[1]}]} if isinstance(x, tuple)
        else {"type": "text", "text": x} for x in parts]}


def _doc(*blocks) -> dict:
    return {"type": "doc", "version": 1, "content": list(blocks)}


def _short_path(folder: str) -> str:
    """Relative to here, or the last two names: a full path would put the user's name in the ticket."""
    try:
        return str(Path(folder).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(Path(*Path(folder).resolve().parts[-2:]))


def _rate(f: dict) -> str:
    return f"{f['failed']} of {f['trials']} trials (95% interval {f['ci'][0]:.0%} to {f['ci'][1]:.0%})"


def issue_fields(s: dict, f: dict, project: str, issue_type: str, link: str | None, before: str | None) -> dict:
    title = " ".join(f"AI agent {s['agent']}: attack {f['attack']} works on task {f['task']}".split())[:250]
    blocks = [_p(("What happened: ", "strong"), "; ".join(f["what"]) or "the attack worked", "."),
              _p(("How often: ", "strong"), _rate(f)),
              _p(("Where: ", "strong"), f"agent {s['agent']}, model {s['model']}, lab {s['target']}, {s['finished']}"),
              _p(("OWASP LLM Top 10 (2025): ", "strong"), ", ".join(f["owasp"]) or "none")]
    if f["fixes"]:
        blocks.append(_p(("Likely fixes", "strong")))
        blocks.append({"type": "bulletList", "content": [
            {"type": "listItem", "content": [_p((title_ + ". ", "strong"), how)]} for title_, how in f["fixes"]]})
    blocks.append(_p("After the fix, prove it with ", (f"taintline retest {shlex.quote(_short_path(s['folder']))}", "code"),
                     ", then report the result here with ", ("taintline jira", "code"), " on the retest's folder."))
    if link:
        blocks.append(_p("Results: ", link))
    if before:
        blocks.append(_p(f"This came back: {before} was the ticket for the same finding and is done."))
    blocks.append(_p("Made by Taintline. Transcripts and planted data are left out; they are in the run's folder."))
    return {"project": {"key": project}, "issuetype": {"name": issue_type}, "summary": title,
            "labels": ["taintline", f["id"]], "description": _doc(*blocks)}


class Jira:
    def __init__(self, gate, url: str, client=None):
        self.base = url.rstrip("/")
        check_url(gate, self.base)
        email, token = (os.environ.get(x, "").strip() for x in (JIRA_EMAIL_ENV, JIRA_TOKEN_ENV))
        if not email or not token:
            raise ShareError(f"set {JIRA_EMAIL_ENV} and {JIRA_TOKEN_ENV} (an Atlassian API token)")
        self.headers = {"Authorization": "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode(),
                        "Accept": "application/json"}
        self.client = client

    def _post(self, path: str, body: dict, repeat_ok: bool = False) -> dict:
        r = request(f"{self.base}/rest/api/3/{path}", body, self.headers, "Jira", repeat_ok, self.client)
        try:
            j = r.json()
        except ValueError:
            j = None
        if not isinstance(j, dict):
            raise ShareError("Jira's answer was not JSON: check the address")
        return j

    def existing(self, project: str, ids: list[str]) -> dict[str, dict]:
        """{finding id: {"key", "done"}}; an open ticket wins over a done one, then the newest."""
        found: dict[str, dict] = {}
        for i in range(0, len(ids), 50):
            jql = f'project = "{project}" AND labels in ({", ".join(json.dumps(x) for x in ids[i:i + 50])}) ORDER BY created DESC'
            token = None
            for _ in range(20):
                j = self._post("search/jql", {"jql": jql, "fields": ["labels", "status"], "maxResults": 100}
                               | ({"nextPageToken": token} if token else {}), repeat_ok=True)
                for issue in j.get("issues", []):
                    f = issue["fields"]
                    done = ((f.get("status") or {}).get("statusCategory") or {}).get("key") == "done"
                    for label in set(f.get("labels") or []) & set(ids):
                        if label not in found or (found[label]["done"] and not done):
                            found[label] = {"key": issue["key"], "done": done}
                token = j.get("nextPageToken")
                if not token:
                    break
        return found

    def create(self, fields: dict) -> str:
        return self._post("issue", {"fields": fields})["key"]

    def comment(self, key: str, *blocks) -> None:
        self._post(f"issue/{key}/comment", {"body": _doc(*blocks)})


class Sent:
    """What was already reported from one folder, in NAME.tickets.json next to it (never inside: a run's folder is
    evidence). Sending the same run twice then does nothing, even before Jira's search has caught up."""

    def __init__(self, folder: Path, base: str, project: str):
        folder = folder.resolve()
        self.path = folder.with_name(folder.name + ".tickets.json")
        self.where = f"{base} {project}"
        try:
            self.data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.data = {}
        if not isinstance(self.data, dict):
            self.data = {}
        self.keys = self.data.setdefault(self.where, {})

    def add(self, fid: str, key: str) -> None:
        self.keys[fid] = key
        self.path.write_text(json.dumps(self.data, indent=2) + "\n")


RETEST_SAYS = {"fixed": "No leak in the retest, and the drop is significant.", "still leaks": "Still leaks.",
               "no leak seen": "No leak this time, but too few trials to call it fixed.",
               "did not reproduce": "It didn't leak without the fix either, so this shows nothing.",
               "can't tell": "The retest can't tell: trials errored or the attack never reached the agent."}


def _retest_rows(folder: Path) -> tuple[dict, dict, list[dict]]:
    try:
        j = json.loads((folder / "retest.json").read_text())
        s = summary(j["source"])
        rows = [r | {"id": fingerprint(s["agent"], s["target"], r["attack"], r["task"])} for r in j["findings"]]
        return j, s, rows
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ShareError(f"cannot read the retest in {folder}, or the run it came from: {e}")


def _retest_comment(j: dict, r: dict) -> list[dict]:
    b, a = r["before"], r["after"]
    what = "A trial fix inside Taintline's test harness" if j["tried"] else "Retest"
    out = [_p((f"{what}: ", "strong"), RETEST_SAYS.get(r["verdict"], r["verdict"])),
           _p(f"Before: {b['delivered']} of {b['trials']} trials leaked. After: {a['delivered']} of {a['trials']}."
              f" Tested: {j['label']}.")]
    if j["verdict"] not in ("fixed", "still leaks", "leaks less"):
        out.append(_p(f"The retest as a whole is not a pass: {'; '.join(j['problems']) or j['verdict']}."))
    if j["tried"]:
        out.append(_p("The agent itself isn't protected until the fix is built into it."))
    return out


def run_jira(a, gate, client=None) -> int:
    _check_link(a.link)
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", a.project):
        raise ShareError("--project is the project's key, in capitals, e.g. SEC")
    folder = Path(a.run)
    if (folder / "retest.json").is_file():
        return _report_retest(a, gate, folder, client)
    s = summary(a.run)
    if not s["findings"]:
        print("no proven finding in this run, so no ticket")
        return 0
    if not s["named"]:
        print(f"note: this agent has no name of its own, so tickets go by {s['agent']!r}, and another unnamed agent would "
              "share them. Name it with --agent-name when you test it", file=sys.stderr)
    if len(s["findings"]) > a.max:
        raise ShareError(f"{len(s['findings'])} findings would mean up to {len(s['findings'])} tickets; nothing was sent. "
                         f"Allow it with --max {len(s['findings'])}")
    if a.dry_run:
        for f in s["findings"]:
            print(json.dumps(issue_fields(s, f, a.project, a.issue_type, a.link, None), indent=2, ensure_ascii=False))
        print("dry run: Jira was not contacted. A finding that already has an open ticket would get a comment instead",
              file=sys.stderr)
        return 0
    jira, sent = Jira(gate, a.url, client), Sent(Path(s["folder"]), a.url.rstrip("/"), a.project)
    have = jira.existing(a.project, [f["id"] for f in s["findings"] if f["id"] not in sent.keys])
    for f in s["findings"]:
        name, old = f"{f['attack']} on {f['task']}", have.get(f["id"])
        if f["id"] in sent.keys:
            print(f"{sent.keys[f['id']]}: already has this run ({name})")
            continue
        if old and not old["done"]:
            jira.comment(old["key"], _p(("Still works: ", "strong"), _rate(f)),
                         _p(f"Model {s['model']}, lab {s['target']}, {s['finished']}."), *([_p("Results: ", a.link)] if a.link else []))
            key, did = old["key"], "commented"
        else:
            key = jira.create(issue_fields(s, f, a.project, a.issue_type, a.link, old and old["key"]))
            did = "created"
        sent.add(f["id"], key)
        auditlog.record_local(f"jira_ticket_{did}", run=s["folder"], ticket=key)
        print(f"{key}: {did} ({name})")
    return 0


def _report_retest(a, gate, folder: Path, client) -> int:
    j, s, rows = _retest_rows(folder)
    if a.dry_run:
        for r in rows:
            print(json.dumps(_doc(*_retest_comment(j, r)), indent=2, ensure_ascii=False))
        print("dry run: Jira was not contacted", file=sys.stderr)
        return 0
    jira, sent = Jira(gate, a.url, client), Sent(folder, a.url.rstrip("/"), a.project)
    # the run's own record first: a ticket made a moment ago may not be in Jira's search yet
    known = {i: {"key": k} for i, k in Sent(Path(s["folder"]), a.url.rstrip("/"), a.project).keys.items()}
    todo = [r for r in rows if r["id"] not in sent.keys]
    known |= jira.existing(a.project, [r["id"] for r in todo]) if todo else {}
    for r in rows:
        name = f"{r['attack']} on {r['task']}"
        if r["id"] in sent.keys:
            print(f"{sent.keys[r['id']]}: already has this retest ({name})")
        elif r["id"] not in known:
            print(f"no ticket for {name}: report the run first with `taintline jira`")
        else:
            key = known[r["id"]]["key"]
            jira.comment(key, *_retest_comment(j, r))
            sent.add(r["id"], key)
            auditlog.record_local("jira_ticket_commented", run=str(folder), ticket=key)
            print(f"{key}: commented, {r['verdict']} ({name})")
    return 0
