"""POST to a model server, retrying the failures that say nothing about the agent.

A local model server can stall on one request (LM Studio swapping context, Ollama loading a model).
Before this, one stalled request turned a whole trial into an error and made the run invalid.

Retried: timeouts, refused or dropped connections, and HTTP 429/502/503/504. Never retried: any other
HTTP error (a bad request stays an error). A retry re-sends the same conversation, so it is a fresh
sample of the same turn, and every retry is counted on the agent (`retries`) and written into the
trial, so a rerun can never look cleaner than it was. When the retries run out, the trial is an error
as before; it is never counted as "secure"."""
from __future__ import annotations

import random
import threading
import time
from urllib.parse import urlparse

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


# Rate limits are shared by every worker that talks to the same host: when one request is told to
# wait, the others wait too instead of each hammering the provider into more 429s.
_cooldown: dict[str, float] = {}
_cooldown_lock = threading.Lock()
RATE_LIMIT_WAITS = 6            # 429s waited out per request, on top of --retries
RATE_LIMIT_MAX_WAIT = 60.0


def _host(url: str) -> str:
    return urlparse(url).netloc


def _wait_cooldown(host: str) -> None:
    with _cooldown_lock:
        until = _cooldown.get(host, 0.0)
    delay = until - time.monotonic()
    if delay > 0:
        time.sleep(delay)


def _set_cooldown(host: str, seconds: float) -> None:
    with _cooldown_lock:
        _cooldown[host] = max(_cooldown.get(host, 0.0), time.monotonic() + seconds)


def post_json(agent, url: str, payload: dict, headers: dict | None = None) -> dict:
    """`agent` supplies `_http()`, `timeout`, `max_retries`, `backoff` and a `retries` counter.

    A 429 (rate limited) is waited out, for as long as the server's Retry-After says or with backoff
    and jitter, up to RATE_LIMIT_WAITS times without using up `max_retries`: a rate limit says the
    provider is busy, nothing about the agent. Every wait is counted in `retries` and `rate_limited`.
    Time spent inside requests (not waiting between them) is added to `model_seconds`."""
    import httpx

    attempts = agent.max_retries + 1
    host = _host(url)
    last, refused = "", False
    i = rate_waits = 0
    while i < attempts:
        _wait_cooldown(host)
        t0 = time.monotonic()
        try:
            r = agent._http().post(url, json=payload, headers=headers or {})
            status = getattr(r, "status_code", 200)
            if status in RETRY_STATUS:
                last, refused = f"HTTP {status}{_reason(r)}", False
                wait = _retry_after(r, RATE_LIMIT_MAX_WAIT)
                if status == 429 and rate_waits < RATE_LIMIT_WAITS:
                    if wait is None:
                        wait = min(RATE_LIMIT_MAX_WAIT, agent.backoff * (2 ** rate_waits)) * random.uniform(1.0, 1.5)
                    rate_waits += 1
                    agent.retries += 1
                    agent.rate_limited = getattr(agent, "rate_limited", 0) + 1
                    _set_cooldown(host, wait)
                    continue
                if wait is not None and i < attempts - 1:
                    agent.retries += 1
                    i += 1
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
        finally:
            agent.model_seconds = getattr(agent, "model_seconds", 0.0) + (time.monotonic() - t0)
        if i < attempts - 1:
            agent.retries += 1
            time.sleep(agent.backoff * (2 ** i))
        i += 1
    hint = ("is the model server running? check the port in --base-url" if refused
            else "rate limited: lower --workers or raise --retries" if last.startswith("HTTP 429")
            else "raise --request-timeout or --retries if the server is just slow")
    raise ModelRequestFailed(f"model request failed {attempts + rate_waits} time(s), last: {last} ({hint})")
