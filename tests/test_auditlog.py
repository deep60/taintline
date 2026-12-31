import json
import threading

import pytest

from taintline import auditlog, runstore
from taintline.cli import main


@pytest.fixture
def log(tmp_path):
    p = tmp_path / "audit.jsonl"
    for i in range(4):
        auditlog.append(p, "pat@acme.example", "opened_run", run_id=i)
    return p


def test_entries_are_chained_and_private(log):
    c = auditlog.check(log)
    assert c["ok"] and c["entries"] == 4 and log.stat().st_mode & 0o077 == 0
    assert [x["run_id"] for x in auditlog.entries(log, 2)] == [3, 2]


@pytest.mark.parametrize("change", [
    lambda ls: [ls[0], ls[1].replace(b"pat", b"sam"), *ls[2:]],         # edited
    lambda ls: [ls[0], *ls[2:]],                                        # removed
    lambda ls: [ls[0], ls[2], ls[1], ls[3]],                            # reordered
    lambda ls: ls[1:],                                                  # the start cut off
    lambda ls: [*ls[:2], b"{oops", *ls[2:]],                            # inserted
])
def test_a_changed_log_is_noticed(log, change, monkeypatch):
    log.write_bytes(b"\n".join(change(auditlog.read(log))) + b"\n")
    assert not auditlog.check(log)["ok"]
    monkeypatch.setenv("TAINTLINE_AUDIT_LOG", str(log))
    with pytest.raises(SystemExit) as ex:
        main(["audit-log"])
    assert ex.value.code == 1


def test_a_cut_off_end_or_rebuilt_log_needs_the_noted_hash(log):
    noted = auditlog.check(log)["newest"]
    auditlog.append(log, "x", "later")
    assert auditlog.check(log, noted)["ok"]                             # it only grew
    log.write_bytes(b"\n".join(auditlog.read(log)[:3]) + b"\n")
    assert auditlog.check(log)["ok"]                                    # the documented limit
    assert not auditlog.check(log, noted)["ok"]
    log.unlink()
    assert not auditlog.check(log, noted)["ok"]


def test_half_a_line_after_a_crash_is_reported_and_doesnt_swallow_the_next(log):
    with log.open("ab") as f:
        f.write(b'{"n":5,"ti')
    auditlog.append(log, "sam", "signed_in")
    c = auditlog.check(log)
    assert c["entries"] == 6 and any("line 5 is damaged" in p for p in c["problems"])
    assert auditlog.entries(log, 1)[0]["who"] == "sam"


def test_many_writers_keep_one_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    ts = [threading.Thread(target=lambda k=k: [auditlog.append(p, f"w{k}", "x", long="y" * 9000) for _ in range(5)])
          for k in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert auditlog.check(p) | {"newest": 0} == {"ok": True, "entries": 30, "newest": 0, "problems": []}


def test_forgetting_a_run_is_logged_next_to_its_history(tmp_path, monkeypatch):
    monkeypatch.delenv("TAINTLINE_AUDIT_LOG", raising=False)
    db = tmp_path / "h.db"
    con = runstore.connect(db)
    con.execute("INSERT INTO runs (path,digest,size,mtime,kind,target,agent,model,prompt,plan,finished_at,delivered,trials,"
                "errors,valid,invalid_reasons,imported_at) VALUES ('p','d',1,1,'live_suite','t','a','m','default','x','2026',0,1,0,1,'[]','n')")
    con.commit()
    con.close()
    main(["runs", "--db", str(db), "forget", "1"])
    (x,) = auditlog.read(tmp_path / "audit.jsonl")
    assert json.loads(x)["action"] == "run_forgotten" and json.loads(x)["run_id"] == 1
