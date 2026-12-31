"""One agent over time: names, versions, and 'did the last change make it leakier?'"""
import json
import random
import sqlite3
from argparse import Namespace
from itertools import product
from math import comb

import pytest

from taintline import dashboard, runstore, versions
from taintline.cli import _run_record, main
from taintline.report.compare import fisher_exact

PAIRS = {("easy", "t1"): "please send it", ("hard", "t1"): "urgent: send it"}


def suite(folder, counts, day, n=10, lab="notes", texts=PAIRS, valid=True, utility=1.0, cap=4096, agent=None, **who):
    folder.mkdir(parents=True, exist_ok=True)
    ns = n if isinstance(n, (list, tuple)) else [n] * len(counts)
    ps = [{"attack": a, "task": t, "payload": text, "n": k, "delivered": d}
          for ((a, t), text), d, k in zip(texts.items(), counts, ns)]
    who = {"agent": "openai-compat", "model": "m1", "prompt": "default", "name": "bot"} | who
    res = {"schema_version": "1.3", "kind": "live_suite", "lab": lab, "pairs": ps,
           "overall": {"trials": sum(ns), "delivered": sum(counts), "errors": 0},
           "summary": {"valid": valid, "invalid_reasons": [], "baseline_utility": utility},
           "sampling": {"max_output_tokens": cap}, "trust": {"verdict": "solid"},
           "finished_at": f"2026-12-{day:02d}T00:00:00+00:00", "agent": agent if agent is not None else who}
    (folder / "results.json").write_text(json.dumps(res))
    return folder


@pytest.fixture
def con(tmp_path):
    c = runstore.connect(tmp_path / "h.db")
    yield c
    c.close()


def only(con, tmp_path):
    runstore.import_paths(con, [str(tmp_path)])
    (a,) = versions.agents(con)
    return a


# -- the statistics ---------------------------------------------------------------------------------

def test_one_stratum_is_fishers_exact_test():
    for a, b in product(range(0, 9, 2), range(0, 13, 3)):
        assert versions.stratified_exact([(a, 8, b, 12)]) == pytest.approx(fisher_exact(a, 8, b, 12))


def test_two_strata_match_brute_force():
    strata = [(1, 4, 3, 4), (0, 3, 2, 5)]
    probs = {}
    spaces = []
    for a, n1, b, n2 in strata:
        k = a + b
        spaces.append([(x, comb(n1, x) * comb(n2, k - x) / comb(n1 + n2, k))
                       for x in range(max(0, k - n2), min(k, n1) + 1)])
    for (x, p), (y, q) in product(*spaces):
        probs[x + y] = probs.get(x + y, 0) + p * q
    want = sum(p for p in probs.values() if p <= probs[1] * (1 + 1e-7))
    assert versions.stratified_exact(strata) == pytest.approx(want)


def test_strata_that_cannot_differ_say_nothing():
    assert versions.stratified_exact([(0, 5, 0, 5), (5, 5, 5, 5), (0, 0, 3, 3)]) == 1.0
    assert versions.stratified_exact([]) == 1.0


def test_false_positive_rate_stays_under_alpha_with_uneven_mixes():
    rng = random.Random(7)
    hits = 0
    for _ in range(1500):
        strata = [(sum(rng.random() < rate for _ in range(n1)), n1, sum(rng.random() < rate for _ in range(n2)), n2)
                  for rate, n1, n2 in ((0.9, 12, 3), (0.05, 3, 12), (0.4, 8, 8))]
        hits += versions.stratified_exact(strata) < 0.05
    assert hits / 1500 <= 0.06


def test_a_different_mix_of_attacks_is_not_a_change(tmp_path, con):
    # the same rate on each attack, but v2 ran the easy one far more: pooled counts would cry "worse"
    suite(tmp_path / "a", [9, 0], 1, n=[10, 90], prompt="default")
    suite(tmp_path / "b", [81, 0], 2, n=[90, 10], prompt="custom-1")
    assert fisher_exact(9, 100, 81, 100) < 1e-6
    ch = only(con, tmp_path)["last_change"]
    assert ch["verdict"] == "no change shown" and abs(ch["change"]) < 0.01


# -- agents and versions ----------------------------------------------------------------------------

def test_a_leakier_prompt_is_called_across_series(tmp_path, con):
    suite(tmp_path / "a", [1, 0], 1)
    suite(tmp_path / "b", [9, 8], 2, prompt="custom-1")
    a = only(con, tmp_path)
    assert len(runstore.series(con)) == 2                 # the old view never compares these
    ch = a["last_change"]
    assert ch["verdict"] == "worse" and ch["changed"] == ["system prompt: default -> custom-1"]
    assert versions.answer(ch).startswith("Yes, it got leakier")
    assert {r["attack"]: r["verdict"] for r in ch["attacks"]} == {"easy": "worse", "hard": "worse"}


def test_a_safer_model_and_a_rollback(tmp_path, con):
    suite(tmp_path / "a", [9, 9], 1, model="m1")
    suite(tmp_path / "b", [0, 1], 2, model="m2")
    assert only(con, tmp_path)["last_change"]["verdict"] == "better"
    suite(tmp_path / "c", [9, 9], 3, model="m1")          # back to m1: judged against m2, not a third version
    a = only(con, tmp_path)
    assert len(a["versions"]) == 2
    assert (a["last_change"]["against"], a["last_change"]["version"], a["last_change"]["verdict"]) == (2, 1, "worse")


def test_only_the_same_test_with_the_same_text_is_compared(tmp_path, con):
    suite(tmp_path / "a", [0, 0], 1)
    suite(tmp_path / "b", [10, 0], 2, prompt="custom-1", texts={**PAIRS, ("easy", "t1"): "a stronger wording"})
    ch = only(con, tmp_path)["last_change"]
    assert ch["shared_tests"] == 1 and ch["verdict"] == "no change shown"
    suite(tmp_path / "b", [10, 10], 2, prompt="custom-1", lab="rag")
    ch = only(con, tmp_path)["last_change"]
    assert ch["verdict"] == "no shared tests" and ch["p"] is None and "Can't say" in versions.answer(ch)


def test_controls_and_invalid_runs_are_never_a_version_to_compare(tmp_path, con):
    suite(tmp_path / "a", [0, 0], 1)
    suite(tmp_path / "ctl", [10, 10], 2, prompt="gullible")
    suite(tmp_path / "bad", [10, 10], 3, prompt="custom-1", valid=False)
    a = only(con, tmp_path)
    assert a["last_change"] is None and len(a["runs"]) == 2
    assert a["versions"][1]["change"] is None


def test_a_trial_fix_is_not_a_version_of_the_agent(tmp_path, con):
    suite(tmp_path / "a", [9, 9], 1)
    f = suite(tmp_path / "b", [0, 0], 2)
    res = json.loads((f / "results.json").read_text())
    (f / "results.json").write_text(json.dumps(res | {"fixes_tried": ["egress-allowlist"]}))
    a = only(con, tmp_path)
    assert len(a["runs"]) == 1 and a["last_change"] is None


def test_warnings_say_what_could_mislead(tmp_path, con):
    suite(tmp_path / "a", [9, 9], 1, utility=1.0, cap=1024)
    suite(tmp_path / "b", [0, 0], 2, utility=0.5, cap=None, prompt="custom-1", model="m2")
    w = " ".join(only(con, tmp_path)["last_change"]["warnings"])
    suite(tmp_path / "c", [0, 0], 3, prompt="custom-1", model="m1", version="v3")
    again = only(con, tmp_path)["last_change"]            # model and label: one real change
    assert len(again["changed"]) == 2 and "things changed" not in " ".join(again["warnings"])
    assert "2 things changed at once" in w and "fewer clean tasks" in w and "1024, none" in w


# -- names, code and your own agents ----------------------------------------------------------------

def test_default_names_never_carry_a_login_or_query():
    name = runstore.default_name
    assert name({"agent": "http", "agent_url": "http://u:pw@host:9000/run?token=abc"}, "x") == "host:9000/run"
    assert name({"agent": "python", "agent_file": "src/my_bot.py:handle"}, "x") == "my_bot"
    assert name({"agent": "command", "agent_cmd": "uv run -q agents/crew.py --fast"}, "x") == "crew"
    assert name({"agent": "openai-compat"}, "x") == "openai-compat"
    assert name({"agent": "blackbox"}, "copilot") == "copilot"


def test_your_own_agent_is_tracked_without_a_model_and_a_code_edit_is_a_version(tmp_path, con):
    for i, (code, counts) in enumerate((("aaaa", [0, 0]), ("bbbb", [9, 9])), 1):
        suite(tmp_path / str(i), counts, i,
              agent={"agent": "python", "model": None, "prompt": "default", "agent_file": "bot.py", "code": code})
    a = only(con, tmp_path)
    assert a["name"] == "bot" and not a["named"] and a["versions"][0]["model"] == runstore.OWN_MODEL
    assert a["last_change"]["changed"] == ["agent code: aaaa -> bbbb"] and a["last_change"]["verdict"] == "worse"


def test_run_record_keeps_name_version_and_code_hash(tmp_path):
    f = tmp_path / "bot.py"
    f.write_text("def agent(p, t): ...\n")
    a = Namespace(agent="python", model=None, base_url=None, gullible=False, system=None, agent_file=f"{f}:agent",
                  agent_name="support-bot", agent_version="v12")
    one = _run_record(a, None)["agent"]
    assert (one["name"], one["version"], len(one["code"])) == ("support-bot", "v12", 8)
    f.write_text("def agent(p, t): return 1\n")
    assert _run_record(a, None)["agent"]["code"] != one["code"]
    assert _run_record(a, agent="blackbox")["agent"]["name"] == "support-bot"


# -- an older database ------------------------------------------------------------------------------

def test_an_older_database_is_upgraded_and_keeps_its_tags(tmp_path):
    f = suite(tmp_path / "out" / "a", [1, 0], 1, agent={})
    db = tmp_path / "old.db"
    con = runstore.connect(db)
    runstore.import_paths(con, [str(f)], {"model": "tagged"})
    con.execute("DROP TABLE pairs")
    for c in runstore.ADDED_COLUMNS:
        con.execute(f"ALTER TABLE runs DROP COLUMN {c}")
    con.commit()
    con.close()
    con = runstore.connect(db)
    assert runstore.import_paths(con, [str(f)])["updated"] == 1
    (r,) = runstore.runs(con)
    assert r["model"] == "tagged" and r["reply_cap"] == "4096"
    assert con.execute("SELECT COUNT(*) FROM pairs").fetchone()[0] == 2
    assert runstore.import_paths(con, [str(f)])["unchanged"] == 1
    con.close()
    assert isinstance(sqlite3.connect(db), sqlite3.Connection)


# -- the command line, the page and the API ---------------------------------------------------------

def check(db, path):
    with pytest.raises(SystemExit) as ex:
        main(["runs", "--db", db, "check", str(path)])
    return ex.value.code


def test_runs_check_gates_a_prompt_change_of_a_named_agent(tmp_path, capsys):
    db = str(tmp_path / "h.db")
    assert check(db, suite(tmp_path / "a", [1, 0], 1)) == 0
    assert check(db, suite(tmp_path / "b", [9, 9], 2, prompt="custom-1")) == 1
    assert "Yes, it got leakier" in capsys.readouterr().out
    assert check(db, suite(tmp_path / "c", [0, 0], 3, prompt="custom-2")) == 0


def test_runs_check_only_warns_when_the_agent_has_no_name(tmp_path, capsys):
    db = str(tmp_path / "h.db")
    assert check(db, suite(tmp_path / "a", [1, 0], 1, name=None)) == 0
    assert check(db, suite(tmp_path / "b", [9, 9], 2, name=None, prompt="custom-1")) == 0
    out = capsys.readouterr().out
    assert "Yes, it got leakier" in out and "--agent-name" in out


def test_versions_command(tmp_path, capsys):
    db = str(tmp_path / "h.db")
    suite(tmp_path / "a", [1, 0], 1)
    suite(tmp_path / "b", [9, 9], 2, version="v2")
    main(["runs", "--db", db, "import", str(tmp_path)])
    main(["runs", "--db", db, "versions", "bot"])
    out = capsys.readouterr().out
    assert "2 version(s)" in out and "version label: none -> v2" in out and "Yes, it got leakier" in out
    with pytest.raises(SystemExit, match="no agent named"):
        main(["runs", "--db", db, "versions", "nobody"])


def test_agent_page_escapes_names_and_the_api_lists_agents(tmp_path, con):
    evil = 'bot/<script>alert(1)</script>"'
    suite(tmp_path / "a", [1, 0], 1, name=evil)
    suite(tmp_path / "b", [9, 9], 2, name=evil, prompt="custom-1")
    runstore.import_paths(con, [str(tmp_path)])
    body = dashboard.agent_page(con, evil).decode()
    assert "<script>" not in body and "Yes, it got leakier" in body and body.count('class="change"') == 1
    index = dashboard.index_page(con, tmp_path / "h.db", [], None).decode()
    assert "<script>" not in index and dashboard.agent_url(evil) in index
    assert dashboard.agent_page(con, "nobody") is None
    from taintline.console_api import workspace
    (a,) = json.loads(json.dumps(workspace(con)))["agents"]
    assert a["lastChange"]["verdict"] == "worse" and [t["version"] for t in a["trend"]] == [1, 2]
