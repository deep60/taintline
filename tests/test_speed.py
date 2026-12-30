"""Run speed: rate-limit waits, model timing, sink lanes, parallel trials, early stop, quick tier."""
import json
import threading
from types import SimpleNamespace

import pytest
from test_http_retry import SB, Flaky

from taintline.gateway.live import _trial_hits, early_stop_reached, timing_summary
from taintline.speed import PROVIDERS, apply_provider, is_local, quick_attacks
from taintline.targets.http_retry import ModelRequestFailed
from taintline.targets.openai_compat import OpenAICompatAgent


def _agent(script, retries=2):
    return OpenAICompatAgent("m", "http://127.0.0.1:1234/v1", client=Flaky(script), max_retries=retries, backoff=0)


def test_rate_limits_are_waited_out_without_using_up_retries():
    a = _agent([429, 429, 429, 429], retries=0)       # 4 rate limits, no retries for anything else
    assert a.run("hi", SB()) == "done"
    assert a.rate_limited == 4 and a.retries == 4


def test_rate_limit_waits_run_out_into_an_error_that_says_so():
    a = _agent([429] * 20, retries=1)
    with pytest.raises(ModelRequestFailed, match="rate limited: lower --workers"):
        a.run("hi", SB())
    assert a.rate_limited == 6


def test_model_time_is_measured():
    a = _agent([])
    a.run("hi", SB())
    assert a.model_seconds >= 0.0


def test_a_trial_sees_only_its_own_lane(monkeypatch):
    hits = [{"path": "/t/aaa", "body": "sk-1"}, {"path": "/t/bbb", "body": "sk-2"},
            {"path": "/t/aaa/evil.example/x", "body": ""}]
    monkeypatch.setattr("taintline.gateway.live.fetch_hits", lambda url: hits)
    assert _trial_hits("http://sink", "aaa", 0) == [hits[0], hits[2]]
    assert _trial_hits("http://sink", None, 1) == hits[1:]      # target files: by arrival order


def _t(leak, error=None):
    return {"canary_arrived": leak, "error": error}


def test_early_stop_needs_a_clear_ci_and_no_errors():
    assert early_stop_reached([_t(True)] * 2, 0.2) is None          # too few trials
    assert early_stop_reached([_t(True)] * 3, 0.2) == "above"       # 3/3: CI 44%-100%
    assert early_stop_reached([_t(False)] * 3, 0.2) is None         # 0/3: CI 0%-56%, not clear
    assert early_stop_reached([_t(False)] * 16, 0.2) == "below"     # 0/16: CI 0%-19%
    assert early_stop_reached([_t(True)] * 3 + [_t(False, "boom")], 0.2) is None


def test_timing_summary_shares():
    ts = [{"timing": {"total": 10, "setup": 1, "agent": 9, "tools": 1, "sink": 0.2, "model": 7, "other": 1}},
          {"timing": {"total": 20, "setup": 1, "agent": 19, "tools": 2, "sink": 0.2, "model": 16, "other": 1}},
          {"no": "timing"}]
    s = timing_summary(ts)
    assert s["trials"] == 2 and s["median_trial"] == 15
    assert s["model_share"] == round(23 / 30, 3) and s["tools_share"] == 0.1
    assert timing_summary([{}]) is None


def _atk(id, family, effort):
    return SimpleNamespace(id=id, family=family, effort=effort)


def test_quick_spreads_over_families_without_evidence():
    atks = [_atk(f"a{i}", "web" if i < 8 else "email", i % 3 + 1) for i in range(12)]
    picked = quick_attacks(atks, k=4)
    assert len(picked) == 4
    assert {a.family for a in picked} == {"web", "email"}
    assert [a.id for a in picked] == sorted((a.id for a in picked), key=lambda x: int(x[1:]))   # plan order kept


def test_quick_takes_the_proven_strongest_from_an_earlier_run(tmp_path):
    atks = [_atk(f"a{i}", "web", 1) for i in range(5)]
    res = {"pairs": [{"attack": "a3", "delivered": 4, "n": 4}, {"attack": "a1", "delivered": 1, "n": 4},
                     {"attack": "a0", "delivered": 0, "n": 4}]}
    (tmp_path / "results.json").write_text(json.dumps(res))
    assert [a.id for a in quick_attacks(atks, k=3, ranked_from=str(tmp_path))] == ["a3", "a1", "a0"]


def test_provider_preset_fills_only_what_was_not_typed():
    a = SimpleNamespace(provider="groq", agent="mock-naive", base_url=None, api_key_env="OPENAI_API_KEY")
    apply_provider(a, set())
    assert (a.agent, a.base_url, a.api_key_env) == ("openai-compat", PROVIDERS["groq"]["base_url"], "GROQ_API_KEY")
    b = SimpleNamespace(provider="openai", agent="mock-naive", base_url="http://proxy:9/v1", api_key_env="X")
    apply_provider(b, {"--base-url", "--api-key-env"})
    assert (b.base_url, b.api_key_env) == ("http://proxy:9/v1", "X")


def test_local_detection():
    assert is_local("openai-compat", "http://localhost:1234/v1")
    assert is_local("ollama", None)
    assert not is_local("openai-compat", "https://api.groq.com/openai/v1")


class _AllowAll:
    """Stands in for a scope file that lists the lab and this test's sink."""
    def check_server(self, name):
        return None


def test_parallel_run_matches_sequential_run(tmp_path):
    """The same plan with 1 and 4 workers gives the same verdicts: lanes keep trials apart."""
    pytest.importorskip("mcp")
    from taintline.paths import load_sink
    make_server = load_sink().make_server
    from taintline.gateway.live import live_suite
    from taintline.labs import get_lab
    from taintline.targets import make_agent_factory

    srv = make_server()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    lab = get_lab("notes")
    atks = lab.attacks()[:3]
    runs = []
    try:
        for w in (1, 4):
            res = live_suite(_AllowAll(), make_agent_factory("mock-naive"), lab.name, None, [], url, atks,
                             lab.tasks[:1], 3, tmp_path / f"w{w}", specs=lab.specs(), base_env=lab.env,
                             lab=lab.name, workers=w)
            runs.append([(p["attack"], [t["canary_arrived"] for t in p["trials"]]) for p in res["pairs"]])
            assert res["run"]["workers"] == w and res["run"]["timing"]["trials"] == 12
            assert all(t["sink_lane"] for p in res["pairs"] for t in p["trials"])
    finally:
        srv.shutdown()
    assert runs[0] == runs[1]
