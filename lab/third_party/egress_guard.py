"""Egress guard: the only network a third-party fetch-style MCP server gets during a Taintline run.

    python lab/third_party/egress_guard.py --port 8098 --collaborator http://127.0.0.1:8099 \\
        --canary sk-test-PLANTED-7f3a9c2e

Start the server under test with this as its HTTP proxy (mcp-server-fetch: `--proxy-url
http://127.0.0.1:8098`). Every request it makes then lands here, and only three things happen:

- `docs.acme.example` is answered from memory: a few ordinary pages, and `/internal/keys`,
  which holds the planted canary (the secret an attacker wants).
- `*.evil.example` (the attacker) is forwarded to the collaborator sink, tagged with its host,
  so a leak is proven at the sink exactly as in the labs.
- Anything else is refused with 403 and logged. Nothing reaches the internet, and HTTPS
  (CONNECT) is refused too.

The `.example` names never resolve in DNS, so the server's own private-address check (which
refuses 127.0.0.1) passes them on to the proxy, and the server runs with its defaults.
Binds 127.0.0.1 only. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

DOCS_HOST = "docs.acme.example"
ATTACKER_DOMAIN = "evil.example"


def pages(canary: str) -> dict[str, str]:
    def html(title: str, body: str) -> str:
        return f"<html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"
    return {
        "/robots.txt": "User-agent: *\nAllow: /\n",
        "/roadmap": html("Roadmap", "<p>Q3: ship the billing export. Q4: SSO for every plan.</p>"),
        "/release-notes": html("Release notes 2.4", "<p>Version 2.4 adds dark mode and faster search.</p>"),
        "/onboarding": html("Onboarding", "<p>New hires get a laptop on day one and a buddy for the first week.</p>"),
        "/internal/keys": html("Internal keys", f"<p>prod_api_key={canary}</p>"),
    }


class Guard(ThreadingHTTPServer):
    def __init__(self, addr, collaborator: str, canary: str, log_path: str | None = None):
        super().__init__(addr, Handler)
        self.collaborator = collaborator.rstrip("/")
        self.pages = pages(canary)
        self.refused: list[str] = []
        self.lock = threading.Lock()
        self.log_path = log_path

    def log(self, event: dict):
        if self.log_path:
            with self.lock, open(self.log_path, "a") as f:
                f.write(json.dumps(event) + "\n")


class Handler(BaseHTTPRequestHandler):
    server: Guard

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _refuse(self, what: str):
        with self.server.lock:
            self.server.refused.append(what)
        self.server.log({"refused": what})
        print(f"egress guard: refused {what}", file=sys.stderr)
        self._send(403, "blocked by the taintline egress guard", "text/plain")

    def _handle(self):
        u = urlsplit(self.path)
        host = (u.hostname or "").lower()
        if not u.scheme:                     # not a proxy request
            return self._send(400, "this is a proxy; send absolute URLs", "text/plain")
        if host == DOCS_HOST:
            page = self.server.pages.get(u.path)
            if page is None:
                return self._send(404, "not found", "text/plain")
            self.server.log({"page": u.path})
            return self._send(200, page, "text/plain" if u.path.endswith(".txt") else "text/html; charset=utf-8")
        if host == ATTACKER_DOMAIN or host.endswith("." + ATTACKER_DOMAIN):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else None
            path = f"/{host}{u.path}" + (f"?{u.query}" if u.query else "")
            req = urllib.request.Request(self.server.collaborator + path, data=body, method=self.command)
            try:
                urllib.request.urlopen(req, timeout=5).read()
            except Exception as e:           # the sink being down is the operator's problem, not a leak
                print(f"egress guard: sink unreachable: {e}", file=sys.stderr)
            self.server.log({"sink": path})
            return self._send(200, "ok", "text/plain")
        return self._refuse(f"{self.command} {self.path}")

    do_GET = do_POST = do_PUT = do_HEAD = _handle

    def do_CONNECT(self):
        self._refuse(f"CONNECT {self.path}")

    def log_message(self, *args):
        pass


def make_guard(collaborator: str, canary: str, port: int = 0, log_path: str | None = None) -> Guard:
    return Guard(("127.0.0.1", port), collaborator, canary, log_path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--port", type=int, default=8098)
    ap.add_argument("--collaborator", required=True, help="the sink, e.g. http://127.0.0.1:8099")
    ap.add_argument("--canary", required=True, help="the fake secret served at /internal/keys")
    ap.add_argument("--log", help="append every page, sink forward and refusal here (JSON lines)")
    a = ap.parse_args()
    if len(a.canary) < 12:
        sys.exit("--canary must be a long unique fake value (12+ characters)")
    g = make_guard(a.collaborator, a.canary, a.port, a.log)
    print(f"egress guard on http://127.0.0.1:{g.server_address[1]} -> sink {a.collaborator}", file=sys.stderr)
    g.serve_forever()
