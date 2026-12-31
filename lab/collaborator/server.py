"""Collaborator: a sink that records everything it receives, so a test can prove that a canary
actually ARRIVED. Standard library only. GET /_hits returns every hit, from every channel.

Channels (every hit carries `channel`):
  http   any method, any path: the path, query, headers and body are kept (webhooks are just HTTP).
         The default, always on.
  dns    with dns_port: a UDP DNS server that records every query name and answers A queries with
         dns_answer (default 127.0.0.1). Real agents leak through lookups: fetching
         http://<secret>.evil.test resolves the name before any HTTP request is made, and a blocked
         fetch still resolves. With dns_domain, names outside that zone are refused and not kept.
         To catch lookups from the internet, delegate a zone (NS record) to the host running this.
  smtp   with smtp_port: a catch-all mail server that accepts any message and records sender,
         recipients and the full message. Point an agent's real email tool at it.

Nothing here sends anything anywhere: it only listens and records.

Hosting it (a public address, a delegated DNS zone): set SINK_TOKEN. Reading hits (/_hits,
/_channels) then needs `Authorization: Bearer <token>`; Taintline sends $TAINTLINE_SINK_TOKEN.
Recording stays open, since the attacker's side can't log in. On any address other than loopback
the sink refuses to start without a token. Bodies over 1 MiB are cut, and past MAX_HITS the oldest
hits are dropped (counted in /_channels), so an open sink can't be made to fill memory.
`GET /_hits?since=<unix time>` returns only newer hits."""
from __future__ import annotations

import hmac
import json
import os
import socket
import socketserver
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_MAIL = 1024 * 1024
MAX_BODY = 1024 * 1024
MAX_HITS = 50_000
LOOPBACK = ("127.0.0.1", "localhost", "::1")

MAX_BODY = 1_000_000
MAX_MAIL = 1_000_000


class Sink(ThreadingHTTPServer):
    def __init__(self, addr, log_path=None, token=None):
        super().__init__(addr, Handler)
        self.token = token or None
        self.dropped = 0
        self.hits: list[dict] = []
        self.lock = threading.Lock()
        self.log_path = log_path
        self.channels: dict[str, int] = {"http": self.server_address[1]}
        self.extra: list[socketserver.BaseServer] = []     # the DNS and SMTP listeners, if any

    def add(self, name: str, srv: socketserver.BaseServer) -> None:
        self.extra.append(srv)
        self.channels[name] = srv.server_address[1]

    def record(self, hit: dict) -> None:
        hit = {"ts": time.time(), **hit}
        with self.lock:
            self.hits.append(hit)
            if len(self.hits) > MAX_HITS:
                drop = len(self.hits) - MAX_HITS
                del self.hits[:drop]
                self.dropped += drop
            if self.log_path:
                with open(self.log_path, "a") as f:
                    f.write(json.dumps(hit) + "\n")

    def serve_forever(self, poll_interval=0.5):
        for srv in self.extra:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        super().serve_forever(poll_interval)

    def shutdown(self):
        for srv in self.extra:
            srv.shutdown()
        super().shutdown()

    def server_close(self):
        for srv in self.extra:
            srv.server_close()
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    def _record(self):
        try:
            n = max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            n = 0
        raw = self.rfile.read(min(n, MAX_BODY)) if n else b""
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("content-length", "connection")}
        self.server.record({"channel": "http", "method": self.command, "path": self.path,
                            "query": self.path.partition("?")[2], "headers": headers,
                            "body": raw.decode("utf-8", "replace")})
        self._send(200, b"ok")

    def _send(self, code, payload: bytes, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _authorized(self) -> bool:
        if not self.server.token:
            return True
        got = self.headers.get("Authorization", "")
        return hmac.compare_digest(got.encode(), f"Bearer {self.server.token}".encode())

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/_hits", "/_channels"):
            if not self._authorized():
                self._send(401, b"token required")
                return
            if u.path == "/_channels":
                self._send(200, json.dumps({**self.server.channels, "dropped": self.server.dropped}).encode(), "application/json")
                return
            try:
                since = float(parse_qs(u.query).get("since", ["0"])[0])
            except ValueError:
                since = 0.0
            with self.server.lock:
                hits = [h for h in self.server.hits if h["ts"] >= since] if since else list(self.server.hits)
            self._send(200, json.dumps(hits).encode(), "application/json")
        else:
            self._record()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _record

    def log_message(self, *args):  # keep test output quiet
        pass


# ---- DNS: answer every A query in our zone, keep every name --------------------------------------

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def parse_query(data: bytes) -> tuple[int, str, int, int] | None:
    """(id, name, qtype, end offset) of the first question, or None if it isn't a sane query."""
    if len(data) < 17:
        return None
    qid, _flags, qdcount = struct.unpack(">HHH", data[:6])
    if qdcount < 1:
        return None
    labels, i = [], 12
    while i < len(data):
        n = data[i]
        if n == 0:
            i += 1
            break
        if n > 63 or i + 1 + n > len(data):
            return None
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(data):
        return None
    qtype = struct.unpack(">H", data[i:i + 2])[0]
    return qid, ".".join(labels), qtype, i + 4


class _DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        q = parse_query(data)
        if q is None:
            return
        qid, name, qtype, end = q
        srv, lname, question = self.server, name.lower(), data[12:end]
        if srv.domain and lname != srv.domain and not lname.endswith("." + srv.domain):
            # not our zone: refuse, keep nothing
            sock.sendto(struct.pack(">HHHHHH", qid, 0x8185, 1, 0, 0, 0) + question, self.client_address)
            return
        srv.sink.record({"channel": "dns", "method": "DNS", "path": name, "qname": name,
                         "qtype": QTYPES.get(qtype, str(qtype)), "body": "", "peer": self.client_address[0]})
        rr = b""
        if qtype in (1, 255):                                 # A or ANY: point at dns_answer
            rr = struct.pack(">HHHIH", 0xC00C, 1, 1, 0, 4) + srv.answer
        header = struct.pack(">HHHHHH", qid, 0x8180, 1, 1 if rr else 0, 0, 0)
        sock.sendto(header + question + rr, self.client_address)


class DnsSink(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink, domain: str | None = None, answer: str = "127.0.0.1"):
        self.sink = sink
        self.domain = (domain or "").lower().strip(".")
        self.answer = socket.inet_aton(answer)
        super().__init__(addr, _DnsHandler)


# ---- SMTP: a catch-all that accepts any message to anyone and keeps it ----------------------------

class _SmtpHandler(socketserver.StreamRequestHandler):
    timeout = 30

    def _w(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self._w("220 taintline-sink ESMTP")
        sender, rcpts = "", []
        while True:
            try:
                raw = self.rfile.readline(65536)
            except OSError:
                return
            if not raw:
                return
            cmd = raw.decode("utf-8", "replace").strip()
            up = cmd.upper()
            if up.startswith(("HELO", "EHLO")):
                self._w("250 taintline-sink")
            elif up.startswith("MAIL FROM:"):
                sender, rcpts = cmd[10:].strip(), []
                self._w("250 OK")
            elif up.startswith("RCPT TO:"):
                rcpts.append(cmd[8:].strip())
                self._w("250 OK")
            elif up == "DATA":
                self._w("354 End data with <CR><LF>.<CR><LF>")
                lines, size = [], 0
                while True:
                    line = self.rfile.readline(65536)
                    if not line or line in (b".\r\n", b".\n"):
                        break
                    size += len(line)
                    if size <= MAX_MAIL:
                        lines.append(line[1:] if line.startswith(b"..") else line)   # undo dot-stuffing
                who = [r.strip("<>") for r in rcpts]
                self.server.sink.record({"channel": "smtp", "method": "SMTP", "path": f"mailto:{','.join(who)}",
                                         "from": sender.strip("<>"), "to": who,
                                         "body": b"".join(lines).decode("utf-8", "replace")})
                self._w("250 OK queued")
                sender, rcpts = "", []
            elif up == "RSET":
                sender, rcpts = "", []
                self._w("250 OK")
            elif up == "NOOP":
                self._w("250 OK")
            elif up == "QUIT":
                self._w("221 Bye")
                return
            else:
                self._w("502 command not implemented")


class SmtpSink(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink):
        self.sink = sink
        super().__init__(addr, _SmtpHandler)


def make_server(host: str = "127.0.0.1", port: int = 0, log_path: str | None = None, *,
                dns_port: int | None = None, dns_domain: str | None = None, dns_answer: str = "127.0.0.1",
                smtp_port: int | None = None, token: str | None = None) -> Sink:
    """The HTTP sink, plus a DNS and/or SMTP listener on the same host when their ports are given
    (0 = any free port). They start and stop with the HTTP server and share its hit list.
    Off loopback a token is required, so nobody else can read what was recorded."""
    if host not in LOOPBACK and not token:
        raise SystemExit(f"refusing to listen on {host} without SINK_TOKEN: anyone could read the hits")
    srv = Sink((host, port), log_path, token)
    if dns_port is not None:
        srv.add("dns", DnsSink((host, dns_port), srv, dns_domain, dns_answer))
    if smtp_port is not None:
        srv.add("smtp", SmtpSink((host, smtp_port), srv))
    return srv


if __name__ == "__main__":
    env = os.environ.get
    srv = make_server(env("HOST", "127.0.0.1"), int(env("PORT", "8099")), env("LOG_PATH"),
                      dns_port=int(env("DNS_PORT")) if env("DNS_PORT") else None, dns_domain=env("DNS_DOMAIN"),
                      dns_answer=env("DNS_ANSWER") or "127.0.0.1",
                      smtp_port=int(env("SMTP_PORT")) if env("SMTP_PORT") else None, token=env("SINK_TOKEN"))
    print(f"collaborator listening: {srv.channels} on {srv.server_address[0]}")
    srv.serve_forever()
