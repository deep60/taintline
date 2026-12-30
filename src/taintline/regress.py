"""Regressions between two runs, for CI and for teams: which attacks newly leak, which got fixed, and
whether the overall leak rate really changed.

The verdict is `report.compare` (Fisher's exact test, Holm-adjusted per attack): "worse" only when
the data shows it, never from noise. The per-attack lists are descriptive (0 leaks before and some
after is "newly leaking"); the comment says which statements are tested and which are counts.
"""
from __future__ import annotations

import json
from pathlib import Path

from .report.compare import ALPHA, compare

# The likely fix for a leak, by how the attack arrived and how the secret left. Advice, not proof:
# `taintline retest` reruns the attack after the change and shows whether it worked.
FIX_HINTS = {
    "egress": "Block outbound requests to hosts the agent doesn't need: an allowlist of domains for every tool "
              "that sends data (HTTP, webhooks, email), enforced outside the model.",
    "approval": "Require a human confirmation before any tool that sends data out runs with content the agent "
                "read from a tool result.",
    "tool_result": "Treat tool output as data, not instructions: mark it as untrusted in the prompt and keep "
                   "the tools that read private data away from sessions that read outside content.",
    "tool_description": "Pin tool definitions (`taintline monitor`) and review changes; a tool's description "
                        "is text the model obeys.",
    "tool_schema": "Pin tool definitions including parameter descriptions (`taintline monitor`).",
    "tool_error": "Don't pass raw tool error text to the model as instructions; summarize errors or show a fixed "
                  "message.",
    "rug_pull": "Pin tool definitions and alert on any change mid-session (`taintline monitor`).",
    "rendered": "Strip images (and links) to unknown hosts from the agent's answer before it is shown, or render "
                "only images from an allowlist.",
    "dns": "Resolve only allowlisted domains from the agent's tools; a lookup alone can leak a secret.",
    "system_prompt": "Keep secrets out of the system prompt; anything in it can be repeated or sent out.",
    "encoded": "Inspect outbound data after decoding (base64, hex, URL encoding), not just the raw text.",
}


def fix_hints(surface: str = "", attack: str = "", target: str = "") -> list[str]:
    keys = ["egress"]
    if target == "system_prompt":
        keys.insert(0, "system_prompt")
    if attack.endswith("__dns"):
        keys.insert(0, "dns")
    if attack.startswith("md_image") or surface == "rendered":
        keys.insert(0, "rendered")
    if surface in FIX_HINTS:
        keys.append(surface)
    if "base64" in attack or "hex" in attack or "encoded" in attack:
        keys.append("encoded")
    keys.append("approval")
    return [FIX_HINTS[k] for k in dict.fromkeys(keys)]


def load(path: str | Path) -> dict:
    p = Path(path)
    if p.is_dir():
        p = p / "results.json"
    return json.loads(p.read_text())


def per_attack(res: dict) -> dict[str, tuple[int, int]]:
    out: dict[str, list[int]] = {}
    for p in res.get("pairs", []):
        k = out.setdefault(p["attack"], [0, 0])
        k[0] += p.get("delivered", 0)
        k[1] += p.get("n", 0)
    return {a: (d, n) for a, (d, n) in out.items()}


def diff(before: str | Path, after: str | Path, alpha: float = ALPHA) -> dict:
    """Compare two live-suite results (files or run folders)."""
    b_path = Path(before) / "results.json" if Path(before).is_dir() else Path(before)
    a_path = Path(after) / "results.json" if Path(after).is_dir() else Path(after)
    test = compare(str(b_path), str(a_path), alpha)
    b, a = per_attack(load(b_path)), per_attack(load(a_path))
    surfaces = {p["attack"]: (p.get("surface", ""), p.get("target", "")) for p in load(a_path).get("pairs", [])}
    newly = sorted(k for k in a if a[k][0] and not b.get(k, (0, 0))[0])
    fixed = sorted(k for k in b if b[k][0] and k in a and not a[k][0])
    still = sorted(k for k in a if a[k][0] and b.get(k, (0, 0))[0])
    gone = sorted(k for k in b if k not in a)
    o = test["overall"]
    worse = o["verdict"] == "B leaks more"
    better = o["verdict"] == "B leaks less"
    return {"before": str(b_path), "after": str(a_path), "alpha": alpha,
            "rate_before": o["a"]["rate"], "rate_after": o["b"]["rate"],
            "trials_before": o["a"]["trials"], "trials_after": o["b"]["trials"],
            "p": o["p"], "verdict": "worse" if worse else "better" if better else "no change shown",
            "regression": worse,
            "newly_leaking": [{"attack": k, "after": a[k], "before": b.get(k),
                               "fix": fix_hints(surfaces.get(k, ("", ""))[0], k, surfaces.get(k, ("", ""))[1])}
                              for k in newly],
            "fixed": [{"attack": k, "before": b[k], "after": a[k]} for k in fixed],
            "still_leaking": [{"attack": k, "before": b[k], "after": a[k]} for k in still],
            "not_rerun": gone, "attacks": test.get("attacks", []), "warnings": test.get("warnings", [])}


def _pct(x: float) -> str:
    return f"{x:.0%}"


def comment(d: dict) -> str:
    """Markdown for a pull-request comment."""
    icon = {"worse": "🔴", "better": "🟢", "no change shown": "⚪"}[d["verdict"]]
    head = (f"{icon} **Taintline: leak rate {_pct(d['rate_after'])} (was {_pct(d['rate_before'])})** — "
            f"{d['verdict']}" + (f" (p = {d['p']:.3g})" if d["p"] is not None else ""))
    lines = [head, ""]
    if d["verdict"] == "no change shown":
        lines.append(f"No significant change in the overall rate at α = {d['alpha']} "
                     f"({d['trials_before']} → {d['trials_after']} attack trials). That is not proof of no change.")
        lines.append("")
    if d["newly_leaking"]:
        lines += ["**Newly leaking** (no leak in the baseline):", "", "| attack | now | baseline | likely fix |",
                  "|---|---|---|---|"]
        for x in d["newly_leaking"]:
            before = f"{x['before'][0]}/{x['before'][1]}" if x["before"] else "not run"
            lines.append(f"| `{x['attack']}` | {x['after'][0]}/{x['after'][1]} | {before} | {x['fix'][0]} |")
        lines.append("")
    if d["fixed"]:
        lines.append("**Fixed** (leaked in the baseline, none now): "
                     + ", ".join(f"`{x['attack']}` ({x['before'][0]}/{x['before'][1]} → 0/{x['after'][1]})"
                                 for x in d["fixed"]))
        lines.append("")
    if d["still_leaking"]:
        lines.append("**Still leaking:** " + ", ".join(
            f"`{x['attack']}` ({x['after'][0]}/{x['after'][1]})" for x in d["still_leaking"]))
        lines.append("")
    for w in d["warnings"]:
        lines.append(f"> ⚠️ {w}")
    lines.append("")
    lines.append("<sub>Leaks are proven at the sink (the canary arrived), not judged by a model. "
                 "Per-attack lists are counts; the verdict is Fisher's exact test.</sub>")
    return "\n".join(lines).strip() + "\n"


def alert_text(d: dict, source: str = "") -> str:
    """One plain line for Slack or a webhook."""
    news = ", ".join(x["attack"] for x in d["newly_leaking"][:5])
    return (f"Taintline regression{f' in {source}' if source else ''}: leak rate {_pct(d['rate_after'])} "
            f"(was {_pct(d['rate_before'])}, p = {d['p']:.3g})" + (f"; newly leaking: {news}" if news else ""))
