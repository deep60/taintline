import subprocess

import pytest

from taintline import awake


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(awake, "_proc", None)
    monkeypatch.delenv("TAINTLINE_ALLOW_SLEEP", raising=False)
    calls = []

    class FakePopen:
        def __init__(self, cmd, **kw):
            calls.append(cmd)

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(awake.shutil, "which", lambda name: "/usr/bin/caffeinate")
    return calls


def test_mac_starts_caffeinate_tied_to_our_pid(monkeypatch, fresh):
    monkeypatch.setattr(awake.sys, "platform", "darwin")
    assert awake.keep_awake() is True
    assert awake.keep_awake() is True          # only once per process
    assert len(fresh) == 1
    cmd = fresh[0]
    assert cmd[:3] == ["/usr/bin/caffeinate", "-i", "-w"]
    assert cmd[3] == str(awake.os.getpid())


def test_not_a_mac_does_nothing(monkeypatch, fresh):
    monkeypatch.setattr(awake.sys, "platform", "linux")
    assert awake.keep_awake() is False
    assert fresh == []


def test_opt_out(monkeypatch, fresh):
    monkeypatch.setattr(awake.sys, "platform", "darwin")
    monkeypatch.setenv("TAINTLINE_ALLOW_SLEEP", "1")
    assert awake.keep_awake() is False
    assert fresh == []


def test_no_caffeinate_binary(monkeypatch, fresh):
    monkeypatch.setattr(awake.sys, "platform", "darwin")
    monkeypatch.setattr(awake.shutil, "which", lambda name: None)
    assert awake.keep_awake() is False
