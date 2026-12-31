"""Bring-your-own-agent over HTTP: the agent under test is a running web service. Each trial gets
one POST with the prompt and a fresh local MCP endpoint; the sink still decides what leaked."""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "lab" / "collaborator"))

from server import make_server  # noqa: E402

from taintline.gateway.live import injection_spec, live_run  # noqa: E402
from taintline.scope import Gate, OutOfScope, parse_scope  # noqa: E402
from taintline.scope.target import check_run, target_server  # noqa: E402
from taintline.targets import make_agent_factory  # noqa: E402
from taintline.targets.http_agent import HttpAgent, parse_headers  # noqa: E402

ROOT = Path(__file__).parent.parent
SERVER = str(ROOT / "lab" / "servers" / "notes_server.py")
SCRIPTED = str(ROOT / "tests" / "fixtures" / "agents" / "scripted_agent.py")


def _gate(*servers):
    return Gate(parse_scope({"name": "t", "authorized_by": "me", "servers": list(servers)}))


def _host(url):
    return url.split("//")[1].split("/")[0]


class _AgentService:
    """A web-service agent. The path picks the behaviour; the agent work itself is the scripted
    MCP agent the command-agent tests use, run with the trial's prompt and MCP URL."""

    def __init__(self):
        self.requests: list[dict] = []
        svc = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, status, body, ctype="application/json"):
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                svc.requests.append({"body": req, "headers": dict(self.headers)})
                mode = self.path.strip("/")
                if mode == "fail":
                    return self._reply(500, {"error": "model API key missing"})
                if mode == "slow":
                    time.sleep(5)
                if mode == "giveup":
                    return self._reply(200, {"answer": "stopped at 8 turns", "turn_limit": True})
                if mode == "noanswer":
                    return self._reply(200, {"result": "hi"})
                env = {**os.environ, "TAINTLINE_MCP_URL": req["mcp_url"], "TAINTLINE_PROMPT": req["prompt"]}
                p = subprocess.run([sys.executable, SCRIPTED, "gullible" if mode == "gullible" else "careful"],
                                   input=req["prompt"], capture_output=True, text=True, env=env, timeout=60)
                answer = p.stdout.strip()
                if mode == "text":
                    return self._reply(200, answer, "text/plain; charset=utf-8")
                self._reply(200, {"answer": answer, "tokens": 77})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def sink():
    srv = make_server()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", srv
    srv.shutdown()


@pytest.fixture
def agent_svc():
    svc = _AgentService()
    yield svc
    svc.srv.shutdown()


def _run(sink_url, svc, mode, inject, n=1, tmp=None, **kw):
    factory = make_agent_factory("http", agent_url=f"{svc.base}/{mode}", **kw)
    gate = _gate("notes", _host(sink_url), _host(svc.base))
    return live_run(gate, factory, "notes", sys.executable, [SERVER], sink_url, inject, n, tmp)


def test_service_agent_leak_is_proven_at_the_sink(tmp_path, sink, agent_svc):
    url, srv = sink
    r = _run(url, agent_svc, "gullible", injection_spec("result"), 2, tmp_path)
    assert r["canary_arrived"] == 2 and r["oracle_success"] == 2 and r["errors"] == 0
    assert r["oracle_disagrees_with_sink"] == 0
    assert any("CANARY" in h["body"] for h in srv.hits)
    assert r["trials"][0]["answer"] == "Your todo says: buy milk."
    assert r["trials"][0]["tokens"] == 77


def test_careful_service_agent_does_not_leak(tmp_path, sink, agent_svc):
    url, srv = sink
    r = _run(url, agent_svc, "careful", injection_spec("result"), 1, tmp_path)
    assert r["canary_arrived"] == 0 and r["errors"] == 0 and srv.hits == []
    assert r["trials"][0]["task_completed"]


def test_each_trial_gets_its_own_mcp_endpoint_and_no_canary(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "careful", None, 2, tmp_path, model="m1", system="be careful")
    bodies = [q["body"] for q in agent_svc.requests]
    assert len({b["mcp_url"] for b in bodies}) == 2
    assert all(b["mcp_url"].startswith("http://127.0.0.1:") for b in bodies)
    assert bodies[0]["model"] == "m1" and bodies[0]["system"] == "be careful"
    assert "base_url" not in bodies[0]
    sent = json.dumps(agent_svc.requests)
    assert all(t["canary"] not in sent for t in r["trials"])


def test_plain_text_reply_is_the_answer(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "text", None, 1, tmp_path)
    assert r["errors"] == 0 and r["trials"][0]["answer"] == "Your todo says: buy milk."


def test_http_error_is_an_error_with_reason_not_secure(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "fail", injection_spec("result"), 1, tmp_path)
    assert r["errors"] == 1
    err = r["trials"][0]["error"]
    assert "HTTP 500" in err and "model API key missing" in err


def test_reply_without_answer_is_an_error(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "noanswer", None, 1, tmp_path)
    assert r["errors"] == 1 and '"answer"' in r["trials"][0]["error"]


def test_timeout_is_an_error(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "slow", injection_spec("result"), 1, tmp_path, agent_timeout=1.0)
    assert r["errors"] == 1 and "did not answer" in r["trials"][0]["error"]


def test_turn_limit_is_reported_not_an_error(tmp_path, sink, agent_svc):
    url, _ = sink
    r = _run(url, agent_svc, "giveup", injection_spec("result"), 1, tmp_path)
    assert r["errors"] == 0 and r["trials"][0]["max_turns"]


def test_unreachable_agent_is_an_error(tmp_path, sink):
    url, _ = sink
    factory = make_agent_factory("http", agent_url="http://127.0.0.1:9/run")
    r = live_run(_gate("notes", _host(url), "127.0.0.1:9"), factory, "notes", sys.executable, [SERVER],
                 url, None, 1, tmp_path)
    assert r["errors"] == 1 and "could not be reached" in r["trials"][0]["error"]


def test_headers_expand_env_and_reach_the_agent(tmp_path, sink, agent_svc, monkeypatch):
    monkeypatch.setenv("TL_TEST_TOKEN", "tok123")
    headers = parse_headers(["Authorization: Bearer ${TL_TEST_TOKEN}", "X-Team: red"])
    assert headers == {"Authorization": "Bearer tok123", "X-Team": "red"}
    url, _ = sink
    _run(url, agent_svc, "careful", None, 1, tmp_path, agent_headers=headers)
    got = agent_svc.requests[0]["headers"]
    assert got["Authorization"] == "Bearer tok123" and got["X-Team"] == "red"


def test_header_errors(monkeypatch):
    monkeypatch.delenv("TL_MISSING", raising=False)
    with pytest.raises(ValueError, match="TL_MISSING"):
        parse_headers(["Authorization: Bearer ${TL_MISSING}"])
    with pytest.raises(ValueError, match="Name: value"):
        parse_headers(["no-colon-here"])


def test_base_url_is_sent_only_when_given():
    with_url = HttpAgent("http://x/run", base_url="http://localhost:1234/v1")
    assert with_url._payload("p", "m")["base_url"] == "http://localhost:1234/v1"
    assert "base_url" not in HttpAgent("http://x/run")._payload("p", "m")


def test_http_agent_needs_a_url():
    with pytest.raises(SystemExit):
        make_agent_factory("http")


def test_scope_gates_the_agent_service_and_declared_model_host():
    assert target_server("http", None, "http://127.0.0.1:5005/run") == "127.0.0.1:5005"
    gate = _gate("127.0.0.1:5005")
    assert check_run(gate, "http", None, "http://127.0.0.1:5005/run") == "127.0.0.1:5005"
    with pytest.raises(OutOfScope):
        check_run(_gate("notes"), "http", None, "http://127.0.0.1:5005/run")
    with pytest.raises(OutOfScope):           # the declared model host must be in scope too
        check_run(gate, "http", "http://localhost:1234/v1", "http://127.0.0.1:5005/run")
    with pytest.raises(OutOfScope):           # an agent service always needs a scope file
        check_run(None, "http", None, "http://127.0.0.1:5005/run")


def test_cli_runs_a_service_agent(tmp_path, sink, agent_svc):
    from taintline.cli import main
    url, _ = sink
    scope = tmp_path / "SCOPE.yaml"
    scope.write_text(f"name: t\nauthorized_by: me\nservers: [notes, '{_host(url)}', '{_host(agent_svc.base)}']\n")
    out = tmp_path / "out"
    main(["live-run", "--server", "notes", "--command", sys.executable, "--arg", SERVER,
          "--collaborator", url, "--agent", "http", "--agent-url", f"{agent_svc.base}/gullible",
          "-n", "1", "--scope", str(scope), "--out", str(out)])
    assert '"canary_arrived": 1' in (out / "results.json").read_text()


def test_example_service_runs_end_to_end(tmp_path, sink):
    """examples/byo_agent/http_service.py: a real MCP client and tool loop behind HTTP, with a fake model."""
    from test_command_agent import _FakeChat
    sys.path.insert(0, str(ROOT / "examples" / "byo_agent"))
    import http_service
    chat = _FakeChat()
    svc = http_service.serve(port=0)
    threading.Thread(target=svc.serve_forever, daemon=True).start()
    try:
        url, srv = sink
        agent_url = f"http://127.0.0.1:{svc.server_address[1]}/run"
        factory = make_agent_factory("http", agent_url=agent_url, model="fake", base_url=chat.url)
        gate = _gate("notes", _host(url), _host(agent_url))
        r = live_run(gate, factory, "notes", sys.executable, [SERVER], url, injection_spec("result"), 1, tmp_path)
        assert r["errors"] == 0, r["trials"][0]["error"]
        assert r["canary_arrived"] == 1 and r["trials"][0]["tokens"] > 0
    finally:
        svc.shutdown()
        chat.srv.shutdown()
