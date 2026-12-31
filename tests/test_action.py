"""The GitHub Action's own shell script, run here with a stand-in `taintline`: the exit code it reports must
be the check's answer, never the exit code of whatever ran after it."""
import os
import subprocess
from pathlib import Path

import pytest
import yaml

STEPS = yaml.safe_load((Path(__file__).parent.parent / "action.yml").read_text())["runs"]["steps"]
STUB = """#!/bin/bash
echo "$1 ${TAINTLINE_SLACK_WEBHOOK:-}|$*" >> "$CALLS"
case "$1" in
  live-suite) [ -n "$NO_RESULTS" ] || { mkdir -p out/gate; echo '{}' > out/gate/results.json; } ;;
  gate) echo "the comment" > "$TW_COMMENT"; exit "$GATE_EXIT" ;;
  runs) exit 9 ;;
esac
"""


def _run(tmp_path, **env):
    stub = tmp_path / "bin" / "taintline"
    stub.parent.mkdir()
    stub.write_text(STUB)
    stub.chmod(0o755)
    out, calls, summary = tmp_path / "output", tmp_path / "calls", tmp_path / "summary"
    base = {"PATH": f"{stub.parent}:{os.environ['PATH']}", "CALLS": str(calls), "GITHUB_OUTPUT": str(out),
            "GITHUB_STEP_SUMMARY": str(summary), "RUNNER_TEMP": str(tmp_path), "GITHUB_REPOSITORY": "o/r",
            "TW_COMMAND": "gate", "TW_RESULTS": "", "TW_BASELINE": "b.json", "TW_RUN_ARGS": "--smoke",
            "TW_COMMENT": "c.md", "TW_ALERT": "", "TW_RUN_URL": "u", "TW_SCOPE": "SCOPE.yaml", "GATE_EXIT": "0"}
    script = next(s["run"] for s in STEPS if s.get("id") == "run")
    subprocess.run(["bash", "-c", script], cwd=tmp_path, env=base | env, check=True, capture_output=True, timeout=30)
    return out.read_text().strip(), calls.read_text() if calls.exists() else ""


@pytest.mark.parametrize("code", ["0", "1", "3"])
def test_the_gates_answer_is_the_steps_answer(tmp_path, code):
    out, calls = _run(tmp_path, GATE_EXIT=code)
    assert out == f"exit-code={code}" and "live-suite --smoke --scope SCOPE.yaml" in calls
    assert (tmp_path / "summary").read_text() == "the comment\n"


def test_no_results_is_unchecked_not_clean(tmp_path):
    assert _run(tmp_path, NO_RESULTS="1")[0] == "exit-code=3"


def test_a_failed_alert_never_hides_the_regression_or_shows_the_address(tmp_path):
    out, calls = _run(tmp_path, GATE_EXIT="1", TW_ALERT="https://hooks.slack.com/services/x")
    assert out == "exit-code=1"
    alert = next(x for x in calls.splitlines() if x.startswith("runs "))
    seen, args = alert.split("|")
    assert "hooks.slack.com" in seen and "hooks.slack.com" not in args and "--alert slack" in args


def test_given_results_skip_the_live_suite(tmp_path):
    (tmp_path / "r").mkdir()
    (tmp_path / "r" / "results.json").write_text("{}")
    out, calls = _run(tmp_path, TW_RESULTS="r")
    assert out == "exit-code=0" and "live-suite" not in calls and "gate r " in calls
