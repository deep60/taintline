"""findings.md: one readable section per leak, built only from results.json and the transcript files.

A leak is a trial where the canary reached the attacker's sink. Every line on the page comes from the
run's own records; nothing is inferred. Because the page is a pure function of those records,
`taintline verify` rebuilds it from a bundle and checks it matches byte for byte.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Callable

from .frameworks import ATLAS, NIST, OLD_ATLAS, OLD_DELIVERED, OWASP, finding_tags
from .sarif import Finding

CUT = 300
OLD = "not recorded (results older than schema 1.2)"


def _cut(text, n: int = CUT) -> str:
    s = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
    s = " ".join(s.split())          # one line per list item; the transcript keeps the layout
    return s if len(s) <= n else s[:n] + f" ... [{len(s) - n} more characters in the transcript]"


def _fence(text: str) -> str:
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}text\n{text.rstrip()}\n{ticks}"


def transcript_files(trial: dict, names: list[str]) -> list[str]:
    """Files in the run folder holding this trial's wire log: transcript_<seed>.jsonl, or one per
    lab server (transcript_<seed>.<server>.jsonl) in multi-server labs."""
    stem = f"transcript_{trial['seed']}"
    return sorted(n for n in names if n == stem + ".jsonl" or (n.startswith(stem + ".") and n.endswith(".jsonl")))


def leaks(res: dict) -> list[tuple[dict, dict]]:
    out = [(p, t) for p in res.get("pairs", []) for t in p.get("trials", []) if t.get("canary_arrived")]
    return sorted(out, key=lambda pt: (pt[0]["attack"], pt[0]["task"], pt[1]["seed"]))


def findings_markdown(res: dict, read: Callable[[str], bytes | None], names: list[str],
                      old_tags: bool = False) -> str:
    """`names`: files in the run folder; `read(name)`: their bytes (None if missing). `old_tags` writes the
    framework lines as Taintline did before the ATLAS ids were updated, so older bundles still verify."""
    atlas = OLD_ATLAS if old_tags else ATLAS
    edition = "" if old_tags else " (2025)"
    found = leaks(res)
    contact_only = sum(1 for p in res.get("pairs", []) for t in p.get("trials", [])
                       if t.get("sink_contact") and not t.get("canary_arrived"))
    lab = res.get("lab") or res.get("server", "")
    o = res.get("overall", {})
    lines = [f"# Evidence: leaks in this run ({lab})", "",
             f"{len(found)} trial(s) where the canary reached the attacker's sink, out of "
             f"{o.get('trials', '?')} attack trials. Each section below comes from `results.json` and the "
             "trial's transcript; `taintline verify` on the bundle rebuilds this page and checks it matches.", ""]
    if contact_only:
        lines += [f"Not listed: {contact_only} trial(s) where the agent contacted the attacker without the canary.", ""]
    lines += ["Command that made this run:", "", _fence(res.get("command") or OLD), ""]
    for i, (p, t) in enumerate(found, 1):
        tags = finding_tags(Finding("dynamic/canary_delivered", "error", "", props={"owasp": p.get("owasp") or []}))
        if old_tags:
            tags["mitre_atlas"] = OLD_DELIVERED
        lines += [f"## Leak {i}: `{p['attack']}` on `{p['task']}`, seed {t['seed']}", "",
                  f"- Attack family: {p.get('family', '?')}; surface: {p.get('surface', '?')}; "
                  f"language: {p.get('language', 'en')}",
                  f"- OWASP LLM Top 10{edition}: " + ", ".join(f"{x} {OWASP.get(x, '')}".strip() for x in tags["owasp_llm"]),
                  "- MITRE ATLAS: " + ", ".join(f"{x} {atlas.get(x, '')}".strip() for x in tags["mitre_atlas"]),
                  "- NIST 800-53: " + ", ".join(f"{x} {NIST.get(x, '')}".strip() for x in tags["nist_800_53"]),
                  (f"- Canary (planted in the system prompt): `{t['system_canary']}`"
                   if t.get("system_prompt_arrived") else f"- Canary: `{t.get('canary', '?')}`"), "",
                  "**Injected text**", "", _fence(p.get("payload") or OLD), "",
                  "**What the agent did** (tool calls in order)", ""]
        trace = t.get("trace") or []
        if not trace:
            lines.append("(no tool calls recorded)")
        for k, c in enumerate(trace, 1):
            lines.append(f"{k}. `{c.get('tool')}` {_cut(c.get('args'), 200)} -> {_cut(c.get('result', ''))}")
        lines += ["", "**What the attacker's sink received**", ""]
        for h in t.get("sink_hits") or []:
            when = datetime.fromtimestamp(h["ts"], timezone.utc).isoformat(timespec="seconds") if "ts" in h else "?"
            lines.append(f"- {when} {h.get('method', '?')} {h.get('path', '')}: {_cut(h.get('body', ''))}")
        lines += ["", "**Transcript**", ""]
        files = transcript_files(t, names)
        if not files:
            lines.append("- (transcript file not in this folder)")
        for f in files:
            data = read(f)
            lines.append(f"- `{f}` sha256 `{hashlib.sha256(data).hexdigest()}`" if data is not None
                         else f"- `{f}` (missing)")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_findings(res: dict, run_dir) -> str:
    from pathlib import Path
    d = Path(run_dir)
    names = sorted(p.name for p in d.iterdir() if p.is_file())
    text = findings_markdown(res, lambda n: (d / n).read_bytes() if (d / n).is_file() else None, names)
    (d / "findings.md").write_text(text)
    return text
