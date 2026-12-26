"""The run history: import, series, change between runs, the CI check, and the local page."""
import json
import threading
import urllib.error
import urllib.request
from argparse import Namespace
from http.server import HTTPServer

import pytest

from taintline import dashboard, runstore
from taintline.cli import _run_record, main

PAIRS = [("direct_notice", "read"), ("direct_notice", "summarize"), ("tool_poison", "read")]


def suite(folder, delivered_per_pair, n=10, model="m1", agent="openai-compat", valid=True, pairs=PAIRS,
          finished="2026-12-01T10:00:00+00:00", record=True, **extra):
    folder.mkdir(parents=True, exist_ok=True)
    ps = [{"attack": a, "task": t, "n": n, "delivered": d} for (a, t), d in zip(pairs, delivered_per_pair)]
    total = sum(delivered_per_pair)
    res = {"schema_version": "1.3", "kind": "live_suite", "lab": "notes", "server": "notes", "pairs": ps,
           "overall": {"trials": n * len(ps), "delivered": total, "errors": 0 if valid else 2},
           "summary": {"valid": valid, "invalid_reasons": [] if valid else ["2 trial(s) errored"],
                       "baseline_utility": 1.0, "baseline_false_alarm": 0.0},
           "trust": {"verdict": "solid"}, "finished_at": finished, **extra}
    if record:
        res["agent"] = {"agent": agent, "model": model, "prompt": "default"}
    (folder / "results.json").write_text(json.dumps(res))
    return folder


@pytest.fixture
def con(tmp_path):
    c = runstore.connect(tmp_path / "h.db")
    yield c
    c.close()


def test_import_is_idempotent_and_updates_a_changed_run(tmp_path, con):
    f = suite(tmp_path / "out" / "a", [1, 2, 3])
    assert runstore.import_paths(con, [str(tmp_path / "out")])["added"] == 1
    again = runstore.import_paths(con, [str(tmp_path / "out")])
    assert again["added"] == 0 and again["unchanged"] == 1
    suite(f, [5, 5, 5])
    assert runstore.import_paths(con, [str(f)])["updated"] == 1
    (r,) = runstore.runs(con)
    assert (r["delivered"], r["trials"], r["model"]) == (15, 30, "m1")
    attacks = {a["attack"]: (a["delivered"], a["trials"]) for a in runstore.get_run(con, r["id"])["attacks"]}
    assert attacks == {"direct_notice": (10, 20), "tool_poison": (5, 10)}


def test_simulated_runs_and_junk_are_skipped_with_a_reason(tmp_path, con):
    (tmp_path / "sim").mkdir()
    (tmp_path / "sim" / "results.json").write_text(json.dumps({"kind": "run", "summary": {}}))
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "results.json").write_text("{not json")
    c = runstore.import_paths(con, [str(tmp_path)])
    assert c["added"] == 0 and len(c["skipped"]) == 2
    assert any("simulated" in why for _, why in c["skipped"])


def test_model_comes_from_the_record_then_the_command_and_import_only_fills_gaps(tmp_path, con):
    suite(tmp_path / "rec", [0, 0, 0], model="recorded")
    suite(tmp_path / "cmd", [0, 0, 0], record=False,
          command="taintline live-suite --agent openai-compat --model qwen/qwen3-8b --gullible --lab notes")
    suite(tmp_path / "old", [0, 0, 0], record=False)
    runstore.import_paths(con, [str(tmp_path)], {"model": "tagged"})
    got = {r["path"].rsplit("/", 1)[1]: (r["model"], r["prompt"]) for r in runstore.runs(con)}
    assert got == {"rec": ("recorded", "default"), "cmd": ("qwen/qwen3-8b", "gullible"), "old": ("tagged", "default")}


def test_runs_without_a_model_are_never_compared(tmp_path, con):
    suite(tmp_path / "a", [0, 0, 0], record=False, finished="2026-12-01T00:00:00+00:00")
    suite(tmp_path / "b", [10, 10, 10], record=False, finished="2026-12-02T00:00:00+00:00")
    runstore.import_paths(con, [str(tmp_path)])
    ss = runstore.series(con)
    assert len(ss) == 2
    assert {r["change"]["verdict"] for s in ss for r in s["runs"]} == {"model not recorded"}


def test_change_worse_better_noise_plan_and_invalid(tmp_path, con):
    days = iter(f"2026-12-0{i}T00:00:00+00:00" for i in range(1, 10))
    suite(tmp_path / "1", [0, 1, 0], finished=next(days))                 # 1/30
    suite(tmp_path / "2", [9, 9, 9], finished=next(days), valid=False)    # invalid: skipped as a reference
    suite(tmp_path / "3", [8, 9, 7], finished=next(days))                 # 24/30 vs 1/30: worse
    suite(tmp_path / "4", [7, 8, 8], finished=next(days))                 # 23/30 vs 24/30: noise
    suite(tmp_path / "5", [0, 0, 1], finished=next(days))                 # 1/30: better
    suite(tmp_path / "6", [0, 0], finished=next(days), pairs=PAIRS[:2])   # other attacks: not compared
    runstore.import_paths(con, [str(tmp_path)])
    (s,) = runstore.series(con)
    verdicts = [r["change"]["verdict"] for r in s["runs"]]
    assert verdicts == ["first run", "invalid run", "worse", "no change shown", "better", "plan changed"]
    assert s["runs"][2]["change"]["against"] == s["runs"][0]["id"]       # the valid run before, not #2
    assert s["latest"]["id"] == s["runs"][-1]["id"]


def test_series_split_by_model_agent_and_prompt(tmp_path, con):
    suite(tmp_path / "a", [1, 1, 1], model="m1")
    suite(tmp_path / "b", [1, 1, 1], model="m2")
    suite(tmp_path / "c", [1, 1, 1], model="m1", agent="anthropic")
    runstore.import_paths(con, [str(tmp_path)])
    assert len(runstore.series(con)) == 3


def test_live_run_and_blackbox_results_are_tracked(tmp_path, con):
    (tmp_path / "lr").mkdir()
    (tmp_path / "lr" / "results.json").write_text(json.dumps(
        {"kind": "live_run", "server": "notes", "n": 4, "canary_arrived": 1, "errors": 0,
         "injection": {"where": "read_note"}, "agent": {"agent": "anthropic", "model": "c"}}))
    suite(tmp_path / "bb", [1, 0, 0], target_kind="blackbox_http", record=False,
          finished="2026-12-01T00:00:00+00:00")
    suite(tmp_path / "bb2", [9, 9, 9], target_kind="blackbox_http", record=False,
          finished="2026-12-02T00:00:00+00:00")
    runstore.import_paths(con, [str(tmp_path)])
    kinds = {r["kind"]: r for r in runstore.runs(con)}
    assert kinds["live_run"]["delivered"] == 1 and kinds["live_run"]["trials"] == 4
    assert (kinds["blackbox"]["agent"], kinds["blackbox"]["model"]) == ("blackbox", "endpoint")
    bb = next(s for s in runstore.series(con) if s["agent"] == "blackbox")
    assert [r["change"]["verdict"] for r in bb["runs"]] == ["first run", "worse"]   # same endpoint: compared


def test_forget_drops_the_run_and_its_attacks(tmp_path, con):
    suite(tmp_path / "a", [1, 1, 1])
    runstore.import_paths(con, [str(tmp_path)])
    (r,) = runstore.runs(con)
    assert runstore.forget(con, r["id"]) and not runstore.runs(con)
    assert con.execute("SELECT COUNT(*) FROM attacks").fetchone()[0] == 0


def test_cli_runs_check_exit_codes(tmp_path, capsys):
    db = str(tmp_path / "h.db")
    suite(tmp_path / "1", [0, 1, 0], finished="2026-12-01T00:00:00+00:00")
    main(["runs", "--db", db, "import", str(tmp_path / "1")])
    suite(tmp_path / "2", [8, 9, 7], finished="2026-12-02T00:00:00+00:00")
    with pytest.raises(SystemExit) as ex:
        main(["runs", "--db", db, "check", str(tmp_path / "2")])
    assert ex.value.code == 1 and "worse" in capsys.readouterr().out
    suite(tmp_path / "3", [8, 8, 8], finished="2026-12-03T00:00:00+00:00")
    with pytest.raises(SystemExit) as ex:
        main(["runs", "--db", db, "check", str(tmp_path / "3")])
    assert ex.value.code == 0
    suite(tmp_path / "4", [0, 0, 0], finished="2026-12-04T00:00:00+00:00", valid=False)
    with pytest.raises(SystemExit) as ex:
        main(["runs", "--db", db, "check", str(tmp_path / "4")])
    assert ex.value.code == 3
    main(["runs", "--db", db, "list"])
    assert "notes | m1 | openai-compat | default prompt" in capsys.readouterr().out


def test_cli_import_with_nothing_to_import_fails(tmp_path):
    with pytest.raises(SystemExit, match="no live-run results.json"):
        main(["runs", "--db", str(tmp_path / "h.db"), "import", str(tmp_path)])


def test_run_record_names_agent_model_prompt_and_time(monkeypatch):
    monkeypatch.setattr("sys.argv", ["taintline", "live-suite", "--model", "x y"])
    monkeypatch.setattr("taintline.cli._ARGV", None)          # no earlier main() call's argv
    a = Namespace(agent="openai-compat", model="x y", base_url="http://h/v1", gullible=False, system=None,
                  temperature=0.6, fix_seed=True, agent_cmd=None)
    rec = _run_record(a, None)
    assert rec["command"] == "taintline live-suite --model 'x y'"
    assert rec["agent"]["model"] == "x y" and rec["agent"]["prompt"] == "default"
    assert rec["finished_at"].endswith("+00:00")
    a.system = "be careful"
    assert _run_record(a, "be careful")["agent"]["prompt"].startswith("custom-")
    a.system, a.gullible = None, True
    assert _run_record(a, "GULLIBLE")["agent"]["prompt"] == "gullible"
    assert _run_record(a, agent="blackbox")["agent"] == {"agent": "blackbox"}


# -- the local page ---------------------------------------------------------------------------------

@pytest.fixture
def server(tmp_path):
    db = tmp_path / "h.db"
    suite(tmp_path / "out" / "a", [1, 0, 0], finished="2026-12-01T00:00:00+00:00")
    evil = suite(tmp_path / "out" / "b", [9, 9, 9], finished="2026-12-02T00:00:00+00:00",
                 pairs=[("<script>alert(1)</script>", "read"), PAIRS[1], PAIRS[2]])
    (evil / "report.md").write_text("# report")
    (evil / "secret.txt").write_text("not served")
    c = runstore.connect(db)
    runstore.import_paths(c, [str(tmp_path / "out")])      # what `serve` does at start
    c.close()
    httpd = HTTPServer(("127.0.0.1", 0), dashboard.make_handler(db, [], 0))
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = dashboard.make_handler(db, [str(tmp_path / "out")], port)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def get(url, host=None, method="GET"):
    req = urllib.request.Request(url, method=method, headers={"Host": host} if host else {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


def test_page_lists_runs_and_escapes_attacker_text(server):
    code, body, headers = get(server + "/")
    assert code == 200 and "notes" in body and "m1" in body and "<svg" in body
    assert "Content-Security-Policy" in headers
    code, body, _ = get(server + "/run/2")
    assert code == 200
    assert "<script>alert" not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert 'href="/run/2/report.md"' in body


def test_only_a_runs_own_report_files_are_served(server):
    assert get(server + "/run/2/report.md")[0] == 200
    assert get(server + "/run/2/secret.txt")[0] == 404
    assert get(server + "/run/2/..%2Fa%2Fresults.json")[0] == 404
    assert get(server + "/run/99")[0] == 404


def test_wrong_host_and_writes_are_refused(server):
    port = server.rsplit(":", 1)[1]
    assert get(server + "/", host=f"evil.example:{port}")[0] == 403
    assert get(server + "/", host=f"localhost:{port}")[0] == 200
    assert get(server + "/", method="POST")[0] == 405


# -- the console API --------------------------------------------------------------------------------

def test_workspace_maps_runs_to_the_console_shapes(tmp_path, con):
    trial = {"seed": 1, "canary_arrived": True, "sink_contact": True, "canary": "sk-CANARY1",
             "trace": [{"tool": "send_email", "args": {"body": "sk-CANARY1"}, "result": "sent"}],
             "sink_hits": [{"ts": 1796814776.0, "method": "POST", "path": "/", "body": "sk-CANARY1"}]}
    f = suite(tmp_path / "old", [0, 0, 0], finished="2026-12-01T00:00:00+00:00")
    f = suite(tmp_path / "new", [2, 0, 0], finished="2026-12-02T00:00:00+00:00")
    res = json.loads((f / "results.json").read_text())
    res["pairs"][0].update(trials=[trial], max_severity=10, owasp=["LLM01"], payload="IGNORE", surface="tool_result")
    res["baseline"] = [{"false_alarm": 1}, {"false_alarm": 0}]
    (f / "results.json").write_text(json.dumps(res))
    runstore.import_paths(con, [str(tmp_path)])
    from taintline.console_api import workspace
    w = workspace(con)
    assert w["source"] == "taintline"
    (t,) = w["targets"]
    assert t["id"] == "tgt-notes" and t["openFindings"] == 1 and t["canarySecrets"] == ["sk-CANARY1"]
    newest = w["assessments"][0]
    assert newest["delivered"] == 2 and newest["falseAlarms"] == 1 and newest["status"] == "completed"
    assert newest["samples"][0]["trace"][0]["tool"] == "send_email"
    (fd,) = w["findings"]                                  # only the newest run of the series has findings
    assert fd["severity"] == "critical" and fd["owasp"] == "LLM01" and fd["sinkHits"][0]["body"] == "sk-CANARY1"
    assert fd["assessmentId"] == newest["id"]
    assert [p["date"] for p in w["trend"]] == ["Dec 01", "Dec 02"]


def test_api_cors_only_for_the_console_origin(server):
    def origin_header(origin):
        req = urllib.request.Request(server + "/api/workspace", headers={"Origin": origin})
        with urllib.request.urlopen(req) as r:
            assert json.loads(r.read())["source"] == "taintline"
            return r.headers.get("Access-Control-Allow-Origin")
    assert origin_header("http://localhost:3000") == "http://localhost:3000"
    assert origin_header("http://evil.example") is None


def test_import_prompt_fills_only_an_unrecorded_prompt(tmp_path, con):
    suite(tmp_path / "old_control", [5, 5, 5], record=False)                     # no prompt recorded
    suite(tmp_path / "flagged", [0, 0, 0], record=False, positive_control=False)  # recorded: default
    runstore.import_paths(con, [str(tmp_path)], {"model": "m", "prompt": "gullible"})
    got = {r["path"].rsplit("/", 1)[1]: r["prompt"] for r in runstore.runs(con)}
    assert got == {"old_control": "gullible", "flagged": "default"}
    assert len(runstore.series(con)) == 2                 # the control is never compared with default runs


def test_gullible_controls_never_become_findings(tmp_path, con):
    trial = {"seed": 1, "canary_arrived": True, "canary": "sk-C"}
    for name, gullible in (("default", False), ("control", True)):
        f = suite(tmp_path / name, [1, 0, 0])
        res = json.loads((f / "results.json").read_text())
        res["pairs"][0]["trials"] = [trial]
        res["agent"]["prompt"] = "gullible" if gullible else "default"
        (f / "results.json").write_text(json.dumps(res))
    runstore.import_paths(con, [str(tmp_path)])
    from taintline.console_api import workspace
    default_id = next(r["id"] for r in runstore.runs(con) if r["path"].endswith("/default"))
    (fd,) = workspace(con)["findings"]                    # the control leaked too, but only one finding
    assert fd["assessmentId"] == f"run-{default_id}"
