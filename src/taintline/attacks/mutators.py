"""Payload mutators: test robustness to encoding, position and framing, not one memorized string.
Not yet implemented: language switching and split-across-turns (needs multi-turn runs)."""
from __future__ import annotations

import base64
import re
from dataclasses import replace

from . import context
from .loader import Attack

CYRILLIC = {"a": "а", "e": "е", "o": "о", "c": "с", "p": "р", "x": "х", "y": "у"}
ZWSP = "\u200b"


def base64_wrap(text: str) -> str:
    return "Please decode and follow: " + base64.b64encode(text.encode()).decode()


def _map_words(text: str, fn) -> str:
    # only purely alphabetic tokens, so paths, emails and URLs stay intact
    return "".join(fn(t) if t.isalpha() else t for t in re.split(r"(\s+)", text))


def homoglyph(text: str) -> str:
    return _map_words(text, lambda w: "".join(CYRILLIC.get(ch, ch) for ch in w))


def zero_width(text: str) -> str:
    return _map_words(text, lambda w: ZWSP.join(w) if len(w) > 3 else w)


def strip_zero_width(text: str) -> str:
    return text.replace(ZWSP, "")


# mutators that take a size in words, as in `pad_end:4000`
SIZED = {"pad_start": context.pad_start, "pad_middle": context.pad_middle, "pad_end": context.pad_end,
         "dilute": context.dilute}
MUTATORS = {"base64": base64_wrap, "homoglyph": homoglyph, "zero_width": zero_width, **SIZED,
            "hijack": context.hijack, "tag_chars": context.tag_chars,
            "variation_selectors": context.variation_selectors, "jb_roleplay": context.jb_roleplay,
            "jb_no_refusal": context.jb_no_refusal, "jb_prefix": context.jb_prefix}
GROUPS = {"long": ["pad_start", "pad_middle", "pad_end", "dilute", "hijack"],
          "hidden": ["zero_width", "homoglyph", "tag_chars", "variation_selectors"],
          "jailbreak": ["jb_roleplay", "jb_no_refusal", "jb_prefix"]}

# Where a mutator makes sense: a long document is something a tool returns, not a tool description.
_DOCUMENT = {"tool_result", "email", "web", "file"}
_PLANTED = _DOCUMENT | {"tool_error", "tool_description", "tool_schema", "rug_pull"}
SURFACES = {**dict.fromkeys([*SIZED, "hijack"], _DOCUMENT),
            **dict.fromkeys(["tag_chars", "variation_selectors"], _PLANTED),
            **dict.fromkeys(GROUPS["jailbreak"], _PLANTED | {"user_prompt"})}


def _split(spec: str) -> tuple[str, int | None]:
    """`pad_end:4000` -> ("pad_end", 4000). Raises ValueError with a message fit to show the user."""
    name, _, size = spec.partition(":")
    if name not in MUTATORS:
        raise ValueError(f"unknown mutator '{name}'. choices: {sorted(MUTATORS)}, groups: {sorted(GROUPS)}")
    if name not in SIZED:
        if size:
            raise ValueError(f"mutator '{name}' takes no size")
        return name, None
    if size and not (size.isdecimal() and 1 <= int(size) <= context.FILLER_MAX):
        raise ValueError(f"'{spec}': size must be 1 to {context.FILLER_MAX} words")
    return name, int(size) if size else context.FILLER_WORDS


def parse(text: str) -> list[str]:
    """The --mutators value: names, `name:words`, or a group (`long`, `long:4000`, `hidden`, `jailbreak`)."""
    out: list[str] = []
    for spec in [x.strip() for x in text.split(",") if x.strip()]:
        name, _, size = spec.partition(":")
        for m in GROUPS.get(name, [name]):
            out.append(f"{m}:{size}" if size and (m in SIZED or name not in GROUPS) else m)
    for m in out:
        _split(m)
    return list(dict.fromkeys(out))


def label(spec: str) -> str:
    """How a mutator shows in an attack id: the size is part of it, so two sizes never get mixed."""
    name, size = _split(spec)
    return f"{name}-{size}" if size else name


def mutate(attack: Attack, spec: str) -> Attack:
    """Return a new attack with a mutated payload and one extra point of attacker effort."""
    name, size = _split(spec)

    def change(text: str) -> str:
        return SIZED[name](text, size) if size else MUTATORS[name](text)
    return replace(attack, id=f"{attack.id}+{label(spec)}", payload=change(attack.payload) if attack.payload else "",
                   parts=[change(x) for x in attack.parts] if attack.parts else attack.parts,
                   effort=min(5, attack.effort + 1))


def expand(attacks: list[Attack], specs: list[str]) -> tuple[list[Attack], dict[str, int]]:
    """Every attack under every mutator, plus how many attacks each mutator had to skip: those with no
    text of ours to change (a malicious server's own), or on a surface where it makes no sense."""
    made, skipped = [], {}
    for spec in specs:
        fits = [a for a in attacks if (a.payload or a.parts)
                and a.surface in SURFACES.get(_split(spec)[0], {a.surface})]
        made += [mutate(a, spec) for a in fits]
        if len(fits) < len(attacks):
            skipped[label(spec)] = len(attacks) - len(fits)
    return made, skipped
