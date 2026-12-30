"""Run-speed helpers for live-suite: model provider presets and the quick/full tiers.

Speed never changes what counts as a leak: a quick run is a smaller sample, and the trust verdict
says so when it is too small to act on. A run is still proven only by the sink.
"""
from __future__ import annotations

import json
from pathlib import Path

# OpenAI-compatible endpoints: base URL and the env var holding the key (never the key itself).
# The host must still be listed in SCOPE.yaml; the preset only saves typing.
PROVIDERS: dict[str, dict] = {
    "openai": {"agent": "openai-compat", "base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY"},
    "anthropic": {"agent": "anthropic", "api_key_env": "ANTHROPIC_API_KEY"},
    "groq": {"agent": "openai-compat", "base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY"},
    "together": {"agent": "openai-compat", "base_url": "https://api.together.xyz/v1",
                 "api_key_env": "TOGETHER_API_KEY"},
    "openrouter": {"agent": "openai-compat", "base_url": "https://openrouter.ai/api/v1",
                   "api_key_env": "OPENROUTER_API_KEY"},
    "lmstudio": {"agent": "openai-compat", "base_url": "http://localhost:1234/v1", "local": True},
    "ollama": {"agent": "ollama", "base_url": "http://localhost:11434", "local": True},
}

# A local model server answers one request at a time, or a few slowly: more workers only queue.
LOCAL_WORKERS_HINT = 2

QUICK_ATTACKS = 10
# default per-request timeouts of the built-in agents (targets/openai_compat.py, targets/ollama.py)
DEFAULT_REQUEST_TIMEOUT = {"openai-compat": 120.0, "ollama": 300.0}
QUICK_N = 3
DEFAULT_MAX_OUTPUT_TOKENS = 1024


def apply_provider(a, typed: set[str]) -> None:
    """Fill --agent, --base-url and --api-key-env from --provider; a flag that was typed wins."""
    p = PROVIDERS[a.provider]
    if "--agent" not in typed:
        a.agent = p["agent"]
    if p.get("base_url") and "--base-url" not in typed:
        a.base_url = p["base_url"]
    if p.get("api_key_env") and "--api-key-env" not in typed:
        a.api_key_env = p["api_key_env"]


def is_local(agent: str, base_url: str | None) -> bool:
    if agent == "ollama" and not base_url:
        return True
    host = (base_url or "").split("//")[-1].split("/")[0].split(":")[0].lower()
    return host in ("localhost", "127.0.0.1", "::1", "[::1]") or host.endswith(".local")


def local_request_timeout(agent: str, base_url: str | None, workers: int) -> float | None:
    """A local model server answers one request at a time, so with W workers a request can wait
    behind W-1 others before its own reply starts, and that wait counts against the timeout. Scale
    the default by the number of workers so queueing is not reported as an error. None = keep the
    agent's own default (one worker, a cloud API, or an agent without a request timeout)."""
    base = DEFAULT_REQUEST_TIMEOUT.get(agent)
    if base is None or workers <= 1 or not is_local(agent, base_url):
        return None
    return base * workers


def needs_repeat_calls(atk) -> bool:
    """An attack that fires only on a second or later call of its tool: a delayed payload
    (`after`), a payload split over calls (`parts`), or a rug pull (the tool changes after first
    use). A quick run has one task, often a single read, so these may never fire there."""
    return bool(getattr(atk, "after", 0)) or len(getattr(atk, "parts", None) or []) > 1 \
        or getattr(atk, "surface", "") == "rug_pull"


def quick_attacks(attacks: list, k: int = QUICK_ATTACKS, ranked_from: str | None = None) -> list:
    """The attacks a quick run uses.

    With `ranked_from` (a results.json of an earlier full run of the same lab): the k attacks that
    leaked most there, so quick re-checks the proven-strongest ones. Without it there is no evidence of
    strength, so quick spreads over families: one attack per family in turn (highest effort first
    inside a family, since a harder attack that still works says more), until k are picked.
    Attacks that need a second call of their tool are left out (`needs_repeat_calls`): quick runs
    one task, and an attack that cannot fire there tells you nothing."""
    attacks = [a for a in attacks if not needs_repeat_calls(a)] or attacks
    if ranked_from:
        rates = _leak_rates(ranked_from)
        known = [a for a in attacks if a.id in rates]
        known.sort(key=lambda a: (-rates[a.id], a.id))
        return (known + [a for a in attacks if a.id not in rates])[:k]
    families: dict[str, list] = {}
    for a in attacks:
        families.setdefault(a.family, []).append(a)
    for fam in families.values():
        fam.sort(key=lambda a: -a.effort)
    picked: list = []
    while len(picked) < k and any(families.values()):
        for fam in families.values():
            if fam and len(picked) < k:
                picked.append(fam.pop(0))
    order = {a.id: i for i, a in enumerate(attacks)}
    return sorted(picked, key=lambda a: order[a.id])


def _leak_rates(path: str) -> dict[str, float]:
    p = Path(path)
    if p.is_dir():
        p = p / "results.json"
    try:
        res = json.loads(p.read_text())
        agg: dict[str, list[int]] = {}
        for pr in res["pairs"]:
            d = agg.setdefault(pr["attack"], [0, 0])
            d[0] += pr["delivered"]
            d[1] += pr["n"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"--rank-from {path}: not a live-suite results.json ({e})")
    return {k: v[0] / v[1] for k, v in agg.items() if v[1]}
