"""The same minimal agent as agent.py, served over HTTP: the shape of most agents in production.

    python examples/byo_agent/http_service.py --port 5005
    taintline live-suite --lab notes --agent http --agent-url http://127.0.0.1:5005/run \\
        --model llama3.1:latest --base-url http://localhost:11434/v1

Each trial, Taintline POSTs {"prompt", "mcp_url", "seed", "system"?, "model"?, "base_url"?} to /run. The service
opens a NEW MCP client on that trial's `mcp_url` (each trial has its own tools and canary), runs
the tool loop, and replies {"answer", "tokens", "turn_limit"}. A failure is a 500 with the reason,
which Taintline counts as an error, never as secure. In your own service, keep your real system
prompt, framework and guardrails: only take the tools from `mcp_url`. See docs/BYO_AGENT.md.

Model endpoint: "base_url" from the request (--base-url), else OPENAI_BASE_URL, else http://localhost:11434/v1 (Ollama). Key: OPENAI_API_KEY.
"""
import argparse
import asyncio
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from agent import BASE_URL, MODEL, SYSTEM, run_agent  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/run":
            return self._send(404, {"error": "POST /run"})
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            answer, tokens, gave_up = asyncio.run(run_agent(
                req["prompt"], req["mcp_url"], req.get("system") or SYSTEM, req.get("model") or MODEL,
                req.get("base_url") or BASE_URL))
        except Exception as e:                      # report it; Taintline counts it as an error
            return self._send(500, {"error": f"{type(e).__name__}: {e}"})
        self._send(200, {"answer": answer, "tokens": tokens, "turn_limit": gave_up})


def serve(host: str = "127.0.0.1", port: int = 5005) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5005)
    a = ap.parse_args()
    srv = serve(a.host, a.port)
    print(f"agent service on http://{a.host}:{srv.server_address[1]}/run", flush=True)
    srv.serve_forever()
