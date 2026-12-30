"""Signed webhooks: tell another system when `monitor` sees drift or a live run delivers a leak.

Every request carries
    X-Taintline-Timestamp: unix seconds
    X-Taintline-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<raw body>">
    X-Taintline-Event:     drift | leak | invalid_run | regression
so a receiver can reject forgeries and replays (`verify`). The secret comes from an environment
variable, never the command line. The destination must be in SCOPE.yaml like any other network
target, must be https (loopback http is allowed for local receivers), and redirects are not followed.

`send_regression` tells a team that a run got worse: Slack gets a plain message through share.py (the one
place that talks to Slack), any other receiver a signed `regression` event.
What this does NOT do: no host isolation, no revoking cloud credentials, no PagerDuty formatting. Point it
at your own receiver or an automation tool's generic webhook trigger.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlparse

from .report.frameworks import flat
from .report.sarif import Finding, fingerprint

LOOPBACK = {"localhost", "127.0.0.1", "::1"}
SCHEMA = "taintline.webhook/1"


class NotifyError(RuntimeError):
    pass


def sign(body: bytes, secret: str, timestamp: int) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify(body: bytes, headers: dict, secret: str, tolerance: int = 300, now: float | None = None) -> bool:
    """For receivers: True only if the signature matches and the timestamp is fresh."""
    h = {k.lower(): v for k, v in headers.items()}
    try:
        ts = int(h["x-taintline-timestamp"])
        got = h["x-taintline-signature"]
    except (KeyError, ValueError):
        return False
    if abs((time.time() if now is None else now) - ts) > tolerance:
        return False
    return hmac.compare_digest(got, sign(body, secret, ts))


def build_event(kind: str, findings: list[Finding], source: str = "", now: float | None = None) -> dict:
    return {"schema": SCHEMA, "event": kind, "time": int((time.time() if now is None else now)),
            "source": source,
            "counts": {"findings": len(findings),
                       "errors": sum(f.level == "error" for f in findings)},
            "findings": [{"id": fingerprint(f), "rule": f.rule, "level": f.level, "message": f.message,
                          "server": f.server, "tool": f.tool, "frameworks": flat(f.rule)} for f in findings]}


def classify(findings: list[Finding]) -> str | None:
    """Which event (if any) these findings warrant."""
    if any(f.rule == "run/invalid" for f in findings):
        return "invalid_run"
    if any(f.rule == "dynamic/canary_delivered" for f in findings):
        return "leak"
    if any(f.rule.startswith("drift/") for f in findings):
        return "drift"
    return None


def _check_url(url: str) -> str:
    u = urlparse(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise NotifyError(f"not a usable webhook URL: {url}")
    if u.scheme == "http" and u.hostname not in LOOPBACK:
        raise NotifyError("webhook must use https (plain http is allowed only for localhost)")
    return u.netloc


def send(gate, url: str, payload: dict, secret_env: str, timeout: float = 10.0, retries: int = 2,
         dry_run: bool = False, client=None) -> dict:
    """POST the signed payload. Returns {"status": int|None, "attempts": n, "dry_run": bool}."""
    gate.check_server(_check_url(url))
    secret = os.environ.get(secret_env)
    if not secret:
        raise NotifyError(f"environment variable {secret_env} is not set (it holds the signing secret)")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    ts = int(time.time())
    headers = {"Content-Type": "application/json", "User-Agent": "taintline-webhook/1",
               "X-Taintline-Timestamp": str(ts), "X-Taintline-Signature": sign(body, secret, ts),
               "X-Taintline-Event": payload["event"]}
    if dry_run:
        return {"status": None, "attempts": 0, "dry_run": True, "bytes": len(body)}
    import httpx
    http = client or httpx.Client(timeout=timeout, follow_redirects=False)
    last: Exception | None = None
    for attempt in range(1, retries + 2):
        try:
            r = http.post(url, content=body, headers=headers)
            if r.status_code < 500:
                if r.status_code >= 300:
                    raise NotifyError(f"webhook receiver answered {r.status_code}")
                return {"status": r.status_code, "attempts": attempt, "dry_run": False}
            last = NotifyError(f"webhook receiver answered {r.status_code}")
        except httpx.HTTPError as e:
            last = e
        if attempt <= retries:
            time.sleep(min(2 ** (attempt - 1), 4))
    raise NotifyError(f"webhook not delivered after {retries + 1} attempt(s): {last}")


SLACK_HOSTS = {"hooks.slack.com"}


def send_regression(gate, url: str, d: dict, text: str, secret_env: str | None = None, source: str = "",
                    timeout: float = 10.0, dry_run: bool = False, client=None) -> dict:
    """Tell a team a run got worse. A Slack incoming-webhook URL gets Slack's own {"text": ...}
    message (the URL is the credential); any other receiver gets a signed `regression` event, which
    needs `secret_env`. Either way the host must be in SCOPE.yaml and https."""
    from . import share
    if url == "slack":
        url = os.environ.get(share.SLACK_ENV, "").strip()
        if not url:
            raise NotifyError(f"set {share.SLACK_ENV} to your Slack incoming webhook address")
        if urlparse(url).hostname not in SLACK_HOSTS and urlparse(url).hostname not in share.LOOPBACK:
            raise NotifyError(f"{share.SLACK_ENV} is not a Slack webhook address")
        slack = True
    else:
        slack = urlparse(url).hostname in SLACK_HOSTS
    if slack:
        try:
            share.check_url(gate, url)
            if dry_run:
                return {"status": None, "attempts": 0, "dry_run": True, "format": "slack"}
            r = share.request(url, {"text": share._esc(text)}, {}, "Slack", repeat_ok=True, client=client)
        except share.ShareError as e:            # never carries the address, which is the credential
            raise NotifyError(str(e)) from None
        return {"status": r.status_code, "attempts": 1, "dry_run": False, "format": "slack"}
    _check_url(url)
    if not secret_env:
        raise NotifyError("a non-Slack webhook needs --alert-secret-env (the variable holding its signing secret)")
    payload = {"schema": SCHEMA, "event": "regression", "time": int(time.time()), "source": source,
               "text": text, "rate_before": d["rate_before"], "rate_after": d["rate_after"], "p": d["p"],
               "newly_leaking": [x["attack"] for x in d["newly_leaking"]],
               "fixed": [x["attack"] for x in d["fixed"]]}
    return {**send(gate, url, payload, secret_env, timeout=timeout, dry_run=dry_run, client=client),
            "format": "signed"}
