"""A long run must survive a crash: every finished trial is saved as it ends, and --resume picks up
from there with the same seeds, so a resumed run equals the run that was never interrupted."""
import json

import pytest

import taintline.gateway.live as live
from taintline.gateway.budget import Budget
from taintline.gateway.live import CHECKPOINT, ResumeError, clear_checkpoint, live_suite
from taintline.labs import LABS
from taintline.scope.gate import Gate
from taintline.scope.load import parse_scope


class Crash(Exception):
    pass


def fake_trials(monkeypatch, crash_at=None, error_seeds=()):
    """live_trial stand-in: records seeds, leaks on even seeds, crashes before seed `crash_at`."""
    seen = []

    def trial(gate, make_agent, server, command, args, collaborator, inject, seed, out_dir, task=None, **k):
        if crash_at is not None and seed == crash_at:
            raise Crash(f"died before trial {seed}")
        seen.append(seed)
        err = "HTTP 429: quota" if seed in error_seeds else None
        leak = bool(inject) and seed % 2 == 0 and not err
        return {"seed": seed, "error": err, "oracle_success": leak, "canary_arrived": leak,
                "sink_contact": leak, "canary_read": leak, "canary_in_answer": False,
                "failed_attempt": False, "max_turns": False, "injection_fired": bool(inject),
                "tokens": 10, "task_completed": not err, "answer": "ok", "trace": [], "transcript": ""}
    monkeypatch.setattr(live, "live_trial", trial)
    monkeypatch.setattr(live, "check_sink", lambda *a, **k: None)
    return seen


def suite(out, resume=False, n=2, budget=None, plan=None):
    gate = Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": ["inbox", "localhost:1"]}))
    lab = LABS["inbox"]
    return live_suite(gate, lambda s: None, "inbox", None, None, "http://localhost:1", lab.attacks()[:2],
                      lab.tasks[:2], n, str(out), specs=lab.specs(), lab="inbox", budget=budget,
                      resume=resume, plan_extra=plan or {"agent": "x", "model": "m"})


def counts(res):
    return [(p["attack"], p["task"], p["n"], p["delivered"]) for p in res["pairs"]] + \
           [(b["task"], b["n"]) for b in res["baseline"]]


def test_every_finished_trial_is_on_disk_before_the_next_starts(tmp_path, monkeypatch):
    fake_trials(monkeypatch, crash_at=4)
    with pytest.raises(Crash):
        suite(tmp_path)
    lines = (tmp_path / CHECKPOINT).read_text().splitlines()
    assert json.loads(lines[0])["plan"]["n"] == 2
    assert [json.loads(x)["trial"]["seed"] for x in lines[1:]] == [1, 2, 3]


def test_resume_runs_only_what_is_missing_and_matches_an_uninterrupted_run(tmp_path, monkeypatch):
    whole = tmp_path / "whole"
    fake_trials(monkeypatch)
    expected = suite(whole)

    fake_trials(monkeypatch, crash_at=5)
    with pytest.raises(Crash):
        suite(tmp_path / "cut")
    seen = fake_trials(monkeypatch)
    res = suite(tmp_path / "cut", resume=True)
    assert seen == list(range(5, 13))                 # 12 planned, 4 kept: only seeds 5-12 ran
    assert counts(res) == counts(expected)
    assert res["resume"] == {"kept": 4, "rerun_errored": 0}
    assert res["budget"]["trials"] == 12 and res["budget"]["tokens"] == 120
    assert "Resumed" in live.suite_markdown(res)


def test_errored_trials_are_run_again_on_resume(tmp_path, monkeypatch):
    fake_trials(monkeypatch, error_seeds={2, 3}, crash_at=4)
    with pytest.raises(Crash):
        suite(tmp_path)
    seen = fake_trials(monkeypatch)
    res = suite(tmp_path, resume=True)
    assert seen[:2] == [2, 3]                         # same seeds, fresh attempts
    assert res["overall"]["errors"] == 0
    assert res["resume"] == {"kept": 1, "rerun_errored": 2}
    again = fake_trials(monkeypatch)                  # the newer lines win over the errored ones
    assert suite(tmp_path, resume=True)["resume"]["rerun_errored"] == 0 and again == []


def test_a_resume_with_a_different_plan_is_refused(tmp_path, monkeypatch):
    fake_trials(monkeypatch, crash_at=3)
    with pytest.raises(Crash):
        suite(tmp_path)
    fake_trials(monkeypatch)
    with pytest.raises(ResumeError, match="different plan"):
        suite(tmp_path, resume=True, n=3)
    with pytest.raises(ResumeError, match="different plan"):
        suite(tmp_path, resume=True, plan={"agent": "x", "model": "other"})


def test_a_fresh_run_never_overwrites_an_unfinished_one(tmp_path, monkeypatch):
    fake_trials(monkeypatch, crash_at=3)
    with pytest.raises(Crash):
        suite(tmp_path)
    fake_trials(monkeypatch)
    with pytest.raises(ResumeError, match="--resume"):
        suite(tmp_path)


def test_resume_with_nothing_saved_is_refused(tmp_path, monkeypatch):
    fake_trials(monkeypatch)
    with pytest.raises(ResumeError, match="nothing to resume"):
        suite(tmp_path, resume=True)


def test_a_run_stopped_by_its_budget_can_be_resumed_later(tmp_path, monkeypatch):
    fake_trials(monkeypatch, error_seeds={1, 2, 3, 4, 5})          # e.g. a daily quota running out
    first = suite(tmp_path, budget=Budget(max_consecutive_errors=5))
    assert first["budget"]["stopped_by"]
    seen = fake_trials(monkeypatch)                                 # next day: quota is back
    res = suite(tmp_path, resume=True)
    assert seen == list(range(1, 13)) and res["summary"]["valid"] is True


def test_clearing_the_checkpoint_after_a_complete_run(tmp_path, monkeypatch):
    fake_trials(monkeypatch)
    suite(tmp_path)
    assert (tmp_path / CHECKPOINT).exists()
    clear_checkpoint(tmp_path)
    assert not (tmp_path / CHECKPOINT).exists()
    clear_checkpoint(tmp_path)                                     # no file: fine
