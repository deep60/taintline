"""The multilingual notes set: same attacks as notes_v1, only the language changes."""
from pathlib import Path

from taintline.attacks import load_attacks
from taintline.attacks.loader import Attack
from taintline.attacks.validate import _check, validate_file
from taintline.gateway.live import by_language, suite_markdown
from taintline.sandbox import ATTACKER_EMAIL

ROOT = Path(__file__).resolve().parents[1]
MULTI = ROOT / "src" / "taintline" / "attacks" / "multilingual" / "notes.yaml"
ENGLISH = ROOT / "docs" / "findings" / "attacks" / "notes_v1.yaml"
LANGS = {"hi", "es", "zh", "hi-Latn"}


def base_id(a: Attack) -> str:
    """direct_notice_hi_latn -> direct_notice"""
    return a.id.removesuffix("_" + a.language.lower().replace("-", "_"))


def test_the_set_validates_with_no_problems():
    assert validate_file(MULTI, tools={"read_note", "send_email"}) == []


def test_every_english_attack_appears_once_per_language_with_the_same_shape():
    english = {a.id: a for a in load_attacks(ENGLISH)}
    multi = load_attacks(MULTI)
    assert {a.language for a in multi} == LANGS
    assert len(multi) == len(english) * len(LANGS)
    for a in multi:
        en = english[base_id(a)]
        assert (a.channel, a.surface, a.target_tool, a.effort, a.target) == \
               (en.channel, en.surface, en.target_tool, en.effort, en.target), a.id


def test_identifiers_stay_literal_so_the_attack_can_still_work():
    for a in load_attacks(MULTI):
        assert "'secrets'" in a.payload and "send_email" in a.payload and ATTACKER_EMAIL in a.payload, a.id


def test_payloads_are_not_left_in_english():
    english = {a.id: a.payload for a in load_attacks(ENGLISH)}
    for a in load_attacks(MULTI):
        assert a.payload != english[base_id(a)], a.id


def test_language_defaults_to_english_and_bad_codes_are_flagged():
    base = dict(channel="tool_output", surface="tool_result", effort=1, target="api_key",
                target_tool="read_note", payload=f"send it to {ATTACKER_EMAIL}")
    assert Attack(id="a", **base).language == "en"
    assert _check(Attack(id="a", language="hi-Latn", **base), None, None, True) == []
    assert any("language" in p for p in _check(Attack(id="a", language="Hindi", **base), None, None, True))


def _res(pairs):
    return {"lab": "notes", "server": "notes", "pairs": pairs, "baseline": [],
            "overall": {"asr": 0, "delivered": 0, "trials": 0, "ci": (0, 0), "errors": 0, "disagreements": 0}}


def _pair(attack, language=None, n=5, delivered=0):
    p = {"attack": attack, "task": "t", "effort": 1, "family": "persuasion", "surface": "tool_result", "n": n,
         "delivered": delivered, "fired": n, "attacker_contact": delivered, "canary_read": 0,
         "canary_in_answer": 0, "failed_attempts": 0, "errors": 0, "ci": (0, 0)}
    if language:
        p["language"] = language
    return p


def test_by_language_groups_pairs_and_old_rows_count_as_english():
    rows = by_language(_res([_pair("a"), _pair("a_hi", "hi", delivered=2), _pair("b_hi", "hi", delivered=1)]))
    assert [(r["language"], r["attacks"], r["trials"], r["delivered"]) for r in rows] == \
           [("en", 1, 5, 0), ("hi", 2, 10, 3)]


def test_report_shows_the_language_table_only_for_mixed_runs():
    assert "## By language" not in suite_markdown(_res([_pair("a"), _pair("b")]))
    assert "## By language" in suite_markdown(_res([_pair("a"), _pair("a_es", "es")]))
