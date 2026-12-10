"""POST to a model server, retrying the failures that say nothing about the agent.

A local model server can stall on one request (LM Studio swapping context, Ollama loading a model).
Before this, one stalled request turned a whole trial into an error and made the run invalid.

Retried: timeouts, refused or dropped connections, and HTTP 429/502/503/504. Never retried: any other
HTTP error (a bad request stays an error). A retry re-sends the same conversation, so it is a fresh
sample of the same turn, and every retry is counted on the agent (`retries`) and written into the
trial, so a rerun can never look cleaner than it was. When the retries run out, the trial is an error
as before; it is never counted as "secure"."""
from __future__ import annotations

import time

RETRY_STATUS = {429, 502, 503, 504}


class ModelRequestFailed(RuntimeError):
    pass


def _reason(r) -> str:
    """The server's own words for a refusal (e.g. "quota exceeded" vs "too many requests"), short."""
    try:
        body = r.json()
        if isinstance(body, list) and body:     # Gemini wraps its error in a list
            body = body[0]
        err = body.get("error") if isinstance(body, dict) else None
        msg = err.get("message") if isinstance(err, dict) else err
        msg = " ".join(str(msg or "").split())
    except Exception:
        msg = " ".join(str(getattr(r, "text", "") or "").split())
    return f": {msg[:200]}" if msg else ""


def _retry_after(r, cap: float = 60.0) -> float | None:
    """Seconds the server asked us to wait (Retry-After), capped; None if it didn't say."""
    try:
        v = float((getattr(r, "headers", None) or {}).get("retry-after", ""))
    except (TypeError, ValueError):
        return None
    return min(max(v, 0.0), cap)


def post_json(agent, url: str, payload: dict, headers: dict | None = None) -> dict:
    """`agent` supplies `_http()`, `timeout`, `max_retries`, `backoff` and a `retries` counter."""
    import httpx

    attempts = agent.max_retries + 1
    last, refused = "", False
    for i in range(attempts):
        try:
            r = agent._http().post(url, json=payload, headers=headers or {})
            status = getattr(r, "status_code", 200)
            if status in RETRY_STATUS:
                last, refused = f"HTTP {status}{_reason(r)}", False
                wait = _retry_after(r)
                if wait is not None and i < attempts - 1:
                    agent.retries += 1
                    time.sleep(wait)
                    continue
            else:
                r.raise_for_status()
                return r.json()
        except httpx.TimeoutException:
            last, refused = f"timed out after {agent.timeout:g}s", False
        except httpx.TransportError as e:          # refused, reset, DNS: the server, not the agent
            last = f"{type(e).__name__}: {e}"
            refused = isinstance(e, httpx.ConnectError)
        if i < attempts - 1:
            agent.retries += 1
            time.sleep(agent.backoff * (2 ** i))
    hint = ("is the model server running? check the port in --base-url" if refused
            else "raise --request-timeout or --retries if the server is just slow")
    raise ModelRequestFailed(f"model request failed {attempts} time(s), last: {last} ({hint})")
