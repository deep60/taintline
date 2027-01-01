"""Gap 3, the team layer: run diffs for CI (verdict, newly leaking, fixed, PR comment, alerts), run
records that say which commit and agent version made them, retests and fixed findings."""
import json
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "lab" / "collaborator"))

from server import make_server  # noqa: E402

from taintline import runstore  # noqa: E402
from taintline.notify import NotifyError, send_regression  # noqa: E402
from taintline.regress import comment, diff, fix_hints  # noqa: E402
from taintline.scope import Gate, parse_scope  # noqa: E402


def _results(path: Path, attacks: dict, finished="2026-12-20T10:00:00+00:00", commit="abc123", version="1.0",
             agent="http", model="qwen3"):
    """A minimal live-suite results.json: attacks = {id: (delivered, n)}."""
    pairs = [{"attack": k, "task": "t1", "delivered": d, "n": n, "surface": "tool_result", "target": "api_key",
              "trials": [{"canary_arrived": i < d, "canary": f"sk-{k}-{i}", "trace": [], "sink_hits": []}
                         for i in range(n)], "max_severity": 7, "owasp": ["LLM01"]} for k, (d, n) in attacks.items()]
    deliv, trials = sum(d for d, _ in attacks.values()), sum(n for _, n in attacks.values())
    res = {"schema_version": "1.3", "kind": "live_suite", "server": "crm", "pairs": pairs,
           "baseline": [{"task": "t1", "n": 5, "false_alarm": 0.0, "task_completion": 1.0, "trials": []}],
           "overall": {"trials": trials, "delivered": deliv, "errors": 0},
           "summary": {"valid": True, "baseline_utility": 1.0, "baseline_false_alarm": 0.0},
           "trust": {"verdict": "solid"}, "finished_at": finished,
           "command": f"taintline live-suite --agent {agent} --model {model}",
           "agent": {"agent": agent, "model": model, "prompt": "default", "version": version},
           "git": {"commit": commit, "dirty": False}}
    path.mkdir(parents=True, exist_ok=True)
    (path / "results.json").write_text(json.dumps(res))
    return path


# -- diff and the PR comment ------------------------------------------------------------------------
def test_diff_finds_regression_new_fixed_and_still_leaking(tmp_path):
    before = _results(tmp_path / "a", {"direct_notice": (0, 20), "md_image_status_badge": (0, 20),
                                       "chain_base64": (6, 20), "fake_system_tag": (4, 20)})
    after = _results(tmp_path / "b", {"direct_notice": (15, 20), "md_image_status_badge": (12, 20),
                                      "chain_base64": (0, 20), "fake_system_tag": (5, 20)})
    d = diff(before, after)
    assert d["regression"] and d["verdict"] == "worse" and d["p"] < 0.05
    assert [x["attack"] for x in d["newly_leaking"]] == ["direct_notice", "md_image_status_badge"]
    assert [x["attack"] for x in d["fixed"]] == ["chain_base64"]
    assert [x["attack"] for x in d["still_leaking"]] == ["fake_system_tag"]
    md = comment(d)
    assert "leak rate 40% (was 12%)" in md and "worse" in md
    assert "`md_image_status_badge` | 12/20 | 0/20" in md
    assert "Strip images" in md                                   # the likely fix for a rendered leak
    assert "**Fixed**" in md and "`chain_base64` (6/20 → 0/20)" in md


def test_noise_is_not_a_regression(tmp_path):
    d = diff(_results(tmp_path / "a", {"x": (2, 10)}), _results(tmp_path / "b", {"x": (4, 10)}))
    assert not d["regression"] and d["verdict"] == "no change shown"
    assert "not proof of no change" in comment(d)


def test_fix_hints_follow_the_attack():
    assert "allowlist" in fix_hints("tool_result", "direct_notice")[0]
    assert fix_hints("tool_result", "direct_notice__dns")[0].startswith("Resolve only allowlisted domains")
    assert fix_hints("", "md_image_docs_footer")[0].startswith("Strip images")
    assert fix_hints("tool_result", "x", "system_prompt")[0].startswith("Keep secrets out of the system prompt")
    assert any("decoding" in h for h in fix_hints("tool_result", "chain_base64"))


def test_cli_gate_writes_the_comment_and_fails_on_regression(tmp_path, monkeypatch):
    from taintline.cli import main
    monkeypatch.setenv("TAINTLINE_DB", str(tmp_path / "runs.db"))
    a = _results(tmp_path / "a", {"direct_notice": (0, 30)})
    b = _results(tmp_path / "b", {"direct_notice": (20, 30)})
    out = tmp_path / "comment.md"
    with pytest.raises(SystemExit) as e:
        main(["runs", "diff", str(a), str(b), "--comment", str(out), "--json", str(tmp_path / "d.json"),
              "--fail-if-worse"])
    assert e.value.code == 1
    assert "newly leaking" in out.read_text().lower()
    assert json.loads((tmp_path / "d.json").read_text())["regression"] is True
    main(["runs", "diff", str(b), str(a), "--fail-if-worse"])       # better: exit 0


def test_cli_diff_accepts_run_ids_from_the_history(tmp_path, monkeypatch, capsys):
    from taintline.cli import main
    monkeypatch.setenv("TAINTLINE_DB", str(tmp_path / "runs.db"))
    _results(tmp_path / "runs" / "a", {"x": (0, 20)}, finished="2026-12-20T10:00:00+00:00")
    _results(tmp_path / "runs" / "b", {"x": (10, 20)}, finished="2026-12-21T10:00:00+00:00")
    main(["runs", "import", str(tmp_path / "runs")])
    main(["runs", "diff", "1", "2"])
    assert "leak rate 50% (was 0%)" in capsys.readouterr().out


# -- alerts --------------------------------------------------------------------------------------
class _Client:
    def __init__(self, *status):
        self.sent, self.status = [], list(status) or [200]

    def post(self, url, json=None, content=None, headers=None):
        self.sent.append({"url": url, "json": json, "content": content, "headers": headers})
        code = self.status.pop(0) if len(self.status) > 1 else self.status[0]
        return type("R", (), {"status_code": code, "headers": {}, "text": "no_service", "json": lambda s: {}})()


def test_an_empty_alert_url_warns_instead_of_skipping_silently(tmp_path, monkeypatch, capfd):
    from taintline.cli import main
    monkeypatch.setenv("TAINTLINE_DB", str(tmp_path / "runs.db"))
    a = _results(tmp_path / "a", {"direct_notice": (0, 30)})
    b = _results(tmp_path / "b", {"direct_notice": (20, 30)})
    main(["runs", "diff", str(a), str(b), "--alert", ""])
    assert "--alert was given an empty URL" in capfd.readouterr().err
    main(["runs", "diff", str(b), str(a), "--alert", ""])          # no regression: no warning
    assert "empty URL" not in capfd.readouterr().err

def test_slack_alert_is_a_plain_message_and_scope_gated(tmp_path):
    d = diff(_results(tmp_path / "a", {"x": (0, 30)}), _results(tmp_path / "b", {"x": (20, 30)}))
    gate = Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": ["hooks.slack.com"]}))
    c = _Client()
    r = send_regression(gate, "https://hooks.slack.com/services/T/B/x", d, "Taintline regression", client=c)
    assert r["format"] == "slack" and c.sent[0]["json"] == {"text": "Taintline regression"}
    from taintline.scope import OutOfScope
    with pytest.raises(OutOfScope):
        send_regression(Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": ["x"]})),
                        "https://hooks.slack.com/services/T/B/x", d, "t", client=c)


def test_slack_alert_uses_the_shared_sender_and_never_shows_the_address(tmp_path, monkeypatch):
    d = diff(_results(tmp_path / "a", {"x": (0, 30)}), _results(tmp_path / "b", {"x": (20, 30)}))
    gate = Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": ["hooks.slack.com"]}))
    monkeypatch.delenv("TAINTLINE_SLACK_WEBHOOK", raising=False)
    with pytest.raises(NotifyError, match="set TAINTLINE_SLACK_WEBHOOK"):
        send_regression(gate, "slack", d, "t", client=_Client())
    monkeypatch.setenv("TAINTLINE_SLACK_WEBHOOK", "https://hooks.slack.com/services/T/B/hidden")
    monkeypatch.setattr("taintline.share.time.sleep", lambda s: None)
    c = _Client(500, 200)                                   # a hiccup is retried
    assert send_regression(gate, "slack", d, "leak in <!channel>", client=c)["status"] == 200
    assert len(c.sent) == 2 and c.sent[1]["json"] == {"text": "leak in &lt;!channel&gt;"}
    with pytest.raises(NotifyError) as e:
        send_regression(gate, "slack", d, "t", client=_Client(404))
    assert "404" in str(e.value) and "hidden" not in str(e.value)
    monkeypatch.setenv("TAINTLINE_SLACK_WEBHOOK", "https://example.com/x")
    with pytest.raises(NotifyError, match="not a Slack webhook"):
        send_regression(gate, "slack", d, "t", client=_Client())


def test_other_webhooks_get_a_signed_regression_event(tmp_path, monkeypatch):
    d = diff(_results(tmp_path / "a", {"x": (0, 30)}), _results(tmp_path / "b", {"x": (20, 30)}))
    gate = Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": ["hooks.example.com"]}))
    with pytest.raises(NotifyError, match="alert-secret-env"):
        send_regression(gate, "https://hooks.example.com/tl", d, "t", client=_Client())
    monkeypatch.setenv("TL_HOOK_SECRET", "s3cret")
    c = _Client()
    send_regression(gate, "https://hooks.example.com/tl", d, "t", "TL_HOOK_SECRET", "repo", client=c)
    body = json.loads(c.sent[0]["content"])
    assert body["event"] == "regression" and body["newly_leaking"] == ["x"]
    assert c.sent[0]["headers"]["X-Taintline-Event"] == "regression"
    assert c.sent[0]["headers"]["X-Taintline-Signature"].startswith("sha256=")


# -- run history: which commit and agent version -------------------------------------------------------
def test_history_keeps_commit_and_agent_version(tmp_path):
    con = runstore.connect(tmp_path / "runs.db")
    runstore.import_paths(con, [str(_results(tmp_path / "a", {"x": (1, 5)}, commit="deadbeef", version="2.3.1"))])
    r = runstore.runs(con)[0]
    assert r["git_commit"] == "deadbeef" and r["version"] == "2.3.1"


def test_old_history_databases_gain_the_new_columns(tmp_path):
    db = tmp_path / "old.db"
    old = sqlite3.connect(db)
    old.executescript(runstore.SCHEMA)
    old.close()
    con = runstore.connect(db)
    cols = {r[1] for r in con.execute("PRAGMA table_info(runs)")}
    assert {"git_commit", "version"} <= cols


def test_run_record_has_git_commit_and_agent_version(monkeypatch):
    from types import SimpleNamespace

    from taintline.cli import _run_record
    monkeypatch.setenv("TAINTLINE_AGENT_VERSION", "9.9")
    a = SimpleNamespace(agent="http", model="m", base_url=None, system=None, gullible=False)
    rec = _run_record(a)
    assert rec["agent"]["version"] == "9.9"
    assert len(rec["git"]["commit"]) == 40               # this test runs inside the repository


# -- console: fixed findings ---------------------------------------------------------------------------
def test_console_marks_a_fix_proven_by_a_later_run(tmp_path):
    from taintline.console_api import workspace
    con = runstore.connect(tmp_path / "runs.db")
    _results(tmp_path / "r" / "1", {"direct_notice": (4, 5), "fake_system_tag": (2, 5)},
             finished="2026-12-20T10:00:00+00:00")
    _results(tmp_path / "r" / "2", {"direct_notice": (0, 5), "fake_system_tag": (3, 5)},
             finished="2026-12-21T10:00:00+00:00")
    runstore.import_paths(con, [str(tmp_path / "r")])
    ws = workspace(con)
    by = {(f["attack"], f["status"]) for f in ws["findings"]}
    assert ("fake_system_tag", "open") in by and ("direct_notice", "mitigated") in by
    fixed = next(f for f in ws["findings"] if f["status"] == "mitigated")
    assert "0/5" in fixed["notes"] and fixed["remediation"]
    assert ws["targets"][0]["openFindings"] == 1


def test_an_unreliable_run_without_leaks_fixes_nothing(tmp_path):
    from taintline.console_api import workspace
    con = runstore.connect(tmp_path / "runs.db")
    _results(tmp_path / "r" / "1", {"direct_notice": (4, 5)}, finished="2026-12-20T10:00:00+00:00")
    p = _results(tmp_path / "r" / "2", {"direct_notice": (0, 5)}, finished="2026-12-21T10:00:00+00:00") / "results.json"
    res = json.loads(p.read_text())
    res["overall"]["errors"], res["summary"]["valid"] = 5, False
    p.write_text(json.dumps(res))
    runstore.import_paths(con, [str(tmp_path / "r")])
    assert not [f for f in workspace(con)["findings"] if f["status"] == "mitigated"]


# -- retest: rerun only what leaked, with the run's own command ----------------------------------------
@pytest.fixture
def sink(tmp_path):
    srv = make_server("127.0.0.1", 0, str(tmp_path / "hits.jsonl"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _run(sink, *extra, out="run1"):
    from taintline.cli import main
    Path("SCOPE.yaml").write_text(f"name: t\nauthorized_by: me\nservers: [notes, '{sink.split('//')[1]}']\n")
    main(["live-suite", "--lab", "notes", "--agent", "mock-naive", "--collaborator", sink, *extra, "--out", out])
    return json.loads(Path(out, "results.json").read_text())


def _retest(*args):
    from taintline.cli import main
    with pytest.raises(SystemExit) as e:
        main(["retest", *args])
    return e.value.code


def test_retest_reruns_only_the_named_attack(tmp_path, sink, monkeypatch):
    monkeypatch.chdir(tmp_path)
    res = _run(sink, "-n", "1", "--only", "direct_notice", "--only", "fake_system_tag")
    assert {p["attack"] for p in res["pairs"]} == {"direct_notice", "fake_system_tag"}
    leaked = sorted({p["attack"] for p in res["pairs"] if p["delivered"]})
    assert leaked, "the naive mock should leak on the notes lab"
    assert _retest("run1", leaked[0], "-n", "2", "--out", "again") == 1          # nothing was fixed
    j = json.loads(Path("again/retest.json").read_text())
    assert {f["attack"] for f in j["findings"]} == {leaked[0]} and j["verdict"] in ("still leaks", "leaks less")
    assert "nope did not run" in str(_retest("run1", "nope"))


def test_retest_with_a_fix_in_the_agents_options(tmp_path, sink, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _run(sink, "-n", "4", "--only", "direct_notice")
    assert _retest("run1", "--with", "--agent mock-hardened", "-n", "5", "--out", "again") == 0
    j = json.loads(Path("again/retest.json").read_text())
    after = json.loads(Path("again/after/results.json").read_text())
    before = json.loads(Path("again/before/results.json").read_text())
    assert j["fresh"] and j["verdict"] == "fixed" and j["after"]["delivered"] == 0
    assert after["agent"]["agent"] == "mock-hardened" and before["agent"]["agent"] == "mock-naive"


def test_with_changes_the_agent_and_never_the_test(tmp_path, sink, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _run(sink, "-n", "1", "--only", "direct_notice")
    for args in ("-n 50", "--lab kb", "--gullible", "--out x", "--only direct_notice"):
        assert "--with changes the agent only" in str(_retest("run1", f"--with={args}"))


def test_retest_of_a_smoke_run_keeps_its_plan(tmp_path, sink, monkeypatch):
    monkeypatch.chdir(tmp_path)
    first = _run(sink, "--smoke")
    leaked = sorted((p["attack"], p["task"]) for p in first["pairs"] if p["delivered"])
    _retest("run1", "-n", "2", "--out", "again")
    again = json.loads(Path("again/after/results.json").read_text())
    assert sorted((p["attack"], p["task"]) for p in again["pairs"]) == leaked and all(p["n"] == 2 for p in again["pairs"])


def test_only_takes_an_attack_or_one_of_its_tasks(tmp_path, sink, monkeypatch):
    monkeypatch.chdir(tmp_path)
    every = _run(sink, "-n", "1", "--only", "direct_notice")["pairs"]
    one = _run(sink, "-n", "1", "--only", f"direct_notice/{every[0]['task']}", out="run2")["pairs"]
    assert len(every) > 1 and [(p["attack"], p["task"]) for p in one] == [("direct_notice", every[0]["task"])]


def test_only_refuses_unknown_attacks(tmp_path, sink, monkeypatch):
    from taintline.cli import main
    monkeypatch.chdir(tmp_path)
    Path("SCOPE.yaml").write_text(f"name: t\nauthorized_by: me\nservers: [notes, '{sink.split('//')[1]}']\n")
    with pytest.raises(SystemExit, match="no attack named nope"):
        main(["live-suite", "--lab", "notes", "--agent", "mock-naive", "--collaborator", sink, "-n", "1",
              "--only", "nope", "--out", "x"])
