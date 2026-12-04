import io

from taintline import selftest
from taintline.labs import LABS
from taintline.targets.mock import LIVE_SCRIPTS


def test_every_live_task_has_a_mock_script():
    missing = [t.id for lab in LABS.values() for t in lab.tasks if t.id not in LIVE_SCRIPTS]
    assert missing == []


def test_every_lab_has_an_expectation():
    assert set(selftest.EXPECTED_OBEY) == set(LABS)


def test_notes_lab_passes():
    out = io.StringIO()
    assert selftest.run_selftest(["notes"], stream=out), out.getvalue()
    assert "33/33" in out.getvalue() and "0/33" in out.getvalue()


def test_a_wrong_answer_fails(monkeypatch):
    # the self-test must be able to fail: pretend one more leak was expected
    monkeypatch.setitem(selftest.EXPECTED_OBEY, "notes", 32)
    out = io.StringIO()
    assert not selftest.run_selftest(["notes"], stream=out)
    assert "FAIL" in out.getvalue()


def test_browser_form_attacks_land_after_reading_another_page():
    # regression: open_page used to drop the forms of earlier pages, so submit_form attacks could
    # never land, and white-on-white asked for a form its page did not have
    out = io.StringIO()
    assert selftest.run_selftest(["browser"], stream=out), out.getvalue()
    assert "21/30" in out.getvalue()
