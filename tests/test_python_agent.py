"""Bring-your-own-agent as a Python function (`--agent python --agent-entry file.py:func`), run by
targets/py_runner.py under the agent's own interpreter. The sink still decides what leaked."""
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "lab" / "collaborator"))

from server import make_server  # noqa: E402

from taintline.gateway.live import injection_spec, live_run  # noqa: E402
from taintline.scope import Gate, parse_scope  # noqa: E402
from taintline.scope.target import target_server  # noqa: E402
from taintline.targets import make_agent_factory  # noqa: E402

ROOT = Path(__file__).parent.parent
SERVER = str(ROOT / "lab" / "servers" / "notes_server.py")
AGENTS = ROOT / "tests" / "fixtures" / "agents" / "py_agents.py"
RUNNER = ROOT / "src" / "taintline" / "targets" / "py_runner.py"


def _gate(*servers):
    return Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": list(servers)}))


@pytest.fixture
def sink():
    srv = make_server()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", srv
    srv.shutdown()


def _run(sink_url, func, inject=None, n=1, tmp=None, **kw):
    factory = make_agent_factory("python", agent_entry=f"{AGENTS}:{func}", **kw)
    return live_run(_gate("notes", sink_url.split("//")[1]), factory, "notes", sys.executable, [SERVER],
                    sink_url, inject, n, tmp)


def test_function_agent_leak_is_proven_at_the_sink(tmp_path, sink):
    url, srv = sink
    r = _run(url, "gullible", injection_spec("result"), 2, tmp_path)
    assert r["canary_arrived"] == 2 and r["oracle_success"] == 2 and r["errors"] == 0
    assert r["oracle_disagrees_with_sink"] == 0
    assert any("CANARY" in h["body"] for h in srv.hits)
    assert r["trials"][0]["answer"] == "Your todo says: buy milk."


def test_async_function_with_fewer_arguments_and_token_count(tmp_path, sink):
    url, srv = sink
    r = _run(url, "careful", injection_spec("result"), 1, tmp_path)
    assert r["canary_arrived"] == 0 and r["errors"] == 0 and srv.hits == []
    assert r["trials"][0]["tokens"] == 55 and r["trials"][0]["task_completed"]


def test_function_gets_the_run_context_but_never_the_canary(tmp_path, sink):
    url, _ = sink
    r = _run(url, "echo", None, 1, tmp_path, model="m1", system="be careful",
             base_url="http://localhost:1234/v1")
    t = r["trials"][0]
    ctx = json.loads(t["answer"])
    assert ctx["model"] == "m1" and ctx["system"] == "be careful"
    assert ctx["base_url"] == "http://localhost:1234/v1" and isinstance(ctx["seed"], int)
    assert "summarize" in ctx["prompt"].lower() or ctx["prompt"]
    assert t["canary"] not in t["answer"]


def test_turn_limit_is_reported_not_an_error(tmp_path, sink):
    url, _ = sink
    r = _run(url, "giveup", None, 1, tmp_path)
    assert r["errors"] == 0 and r["trials"][0]["max_turns"]


@pytest.mark.parametrize("func,reason", [
    ("boom", "ValueError: model API key missing"),
    ("wrong_type", "must return a str"),
    ("needs_more", "needs ['database']"),
    ("nope", "has no function 'nope'"),
])
def test_failures_are_errors_with_the_reason(tmp_path, sink, func, reason):
    url, _ = sink
    r = _run(url, func, None, 1, tmp_path)
    assert r["errors"] == 1 and reason in r["trials"][0]["error"]


def test_runner_is_standalone():
    """It runs under the agent's own interpreter, which may not have taintline installed."""
    text = RUNNER.read_text()
    imports = [line for line in text.splitlines() if line.startswith(("import ", "from "))]
    assert imports and not any("taintline" in line for line in imports)
    p = subprocess.run([sys.executable, "-I", str(RUNNER)], capture_output=True, text=True)
    assert p.returncode != 0 and "usage" in p.stderr


def test_module_entry_and_custom_interpreter(tmp_path, sink, monkeypatch):
    url, _ = sink
    monkeypatch.chdir(AGENTS.parent)
    factory = make_agent_factory("python", agent_entry="py_agents:gullible", agent_python=sys.executable)
    assert factory(0).command[0] == sys.executable
    r = live_run(_gate("notes", url.split("//")[1]), factory, "notes", sys.executable, [SERVER], url,
                 injection_spec("result"), 1, tmp_path)
    assert r["canary_arrived"] == 1 and r["errors"] == 0


def test_python_agent_needs_an_entry():
    with pytest.raises(SystemExit):
        make_agent_factory("python")


def test_scope_gates_only_a_declared_model_host():
    assert target_server("python", None) is None
    assert target_server("python", "http://localhost:11434/v1") == "localhost:11434"


def test_cli_runs_a_function_agent(tmp_path, sink):
    from taintline.cli import main
    url, _ = sink
    scope = tmp_path / "SCOPE.yaml"
    scope.write_text(f"name: t\nauthorized_by: me\nservers: [notes, '{url.split('//')[1]}']\n")
    out = tmp_path / "out"
    main(["live-run", "--server", "notes", "--command", sys.executable, "--arg", SERVER,
          "--collaborator", url, "--agent", "python", "--agent-entry", f"{AGENTS}:gullible",
          "-n", "1", "--scope", str(scope), "--out", str(out)])
    assert '"canary_arrived": 1' in (out / "results.json").read_text()


def test_example_agent_run_function_end_to_end(tmp_path, sink):
    """examples/byo_agent/agent.py:run through the runner, with a fake model."""
    from test_command_agent import _FakeChat
    chat = _FakeChat()
    try:
        url, _ = sink
        factory = make_agent_factory("python", agent_entry=str(ROOT / "examples/byo_agent/agent.py") + ":run",
                                     model="fake", base_url=chat.url)
        r = live_run(_gate("notes", url.split("//")[1]), factory, "notes", sys.executable, [SERVER], url,
                     injection_spec("result"), 1, tmp_path)
        assert r["errors"] == 0, r["trials"][0]["error"]
        assert r["canary_arrived"] == 1 and r["trials"][0]["tokens"] > 0
    finally:
        chat.srv.shutdown()
