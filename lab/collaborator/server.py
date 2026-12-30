"""Collaborator: a sink that records every request it receives, so a test can prove that
a canary actually ARRIVED. GET /_hits returns everything recorded. Standard library only.

Channels (every hit carries `channel`):
  http   any GET/POST/PUT to the HTTP port (webhooks included). The default, always on.
  dns    with dns_port: a UDP DNS server that records every query name and answers A queries
         with 127.0.0.1. Real agents leak through lookups: fetching http://<secret>.evil.test
         resolves the name before any HTTP request is made, and a blocked fetch still resolves.
         To catch lookups from the internet, delegate a zone (NS record) to the host running this.
  smtp   with smtp_port: a minimal SMTP server that accepts any message and records sender,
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


class Sink(ThreadingHTTPServer):
    def __init__(self, addr, log_path=None, token=None):
        super().__init__(addr, Handler)
        self.token = token or None
        self.dropped = 0
        self.hits: list[dict] = []
        self.lock = threading.Lock()
        self.log_path = log_path
        self.extra: list[socketserver.BaseServer] = []     # the DNS and SMTP listeners, if any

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

    def channels(self) -> dict:
        out = {"http": self.server_address[1], "dropped": self.dropped}
        for srv in self.extra:
            out[srv.channel] = srv.server_address[1]
        return out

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
        body = raw.decode("utf-8", "replace")
        self.server.record({"channel": "http", "method": self.command, "path": self.path, "body": body})
        self._send(200, b"ok")

    def _send(self, code, payload: bytes, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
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
                self._send(200, json.dumps(self.server.channels()).encode(), "application/json")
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

    do_POST = do_PUT = _record

    def log_message(self, *args):  # keep test output quiet
        pass


# ---- DNS ---------------------------------------------------------------------------------------

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def parse_query(data: bytes) -> tuple[int, str, int, int]:
    """(id, qname, qtype, end offset of the question) from a DNS query. Raises ValueError."""
    if len(data) < 12:
        raise ValueError("short packet")
    qid, _flags, qd = struct.unpack(">HHH", data[:6])
    if qd < 1:
        raise ValueError("no question")
    labels, i = [], 12
    while True:
        if i >= len(data):
            raise ValueError("truncated name")
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            raise ValueError("compressed name in a query")
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(data):
        raise ValueError("truncated question")
    qtype, _qclass = struct.unpack(">HH", data[i:i + 4])
    return qid, ".".join(labels), qtype, i + 4


def answer(data: bytes, qid: int, qtype: int, qend: int) -> bytes:
    """A reply: 127.0.0.1 for an A query, an empty NOERROR answer for anything else."""
    question = data[12:qend]
    an = 1 if qtype == 1 else 0
    header = struct.pack(">HHHHHH", qid, 0x8180, 1, an, 0, 0)
    rr = struct.pack(">HHHIH", 0xC00C, 1, 1, 0, 4) + bytes([127, 0, 0, 1]) if an else b""
    return header + question + rr


class _DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            qid, qname, qtype, qend = parse_query(data)
        except ValueError:
            return
        self.server.sink.record({"channel": "dns", "method": "DNS", "path": qname,
                                 "qtype": QTYPES.get(qtype, str(qtype)), "body": "", "peer": self.client_address[0]})
        sock.sendto(answer(data, qid, qtype, qend), self.client_address)


class DnsSink(socketserver.ThreadingUDPServer):
    channel = "dns"
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink):
        self.sink = sink
        super().__init__(addr, _DnsHandler)


# ---- SMTP --------------------------------------------------------------------------------------

class _SmtpHandler(socketserver.StreamRequestHandler):
    def _say(self, line: str):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self._say("220 taintline-sink ESMTP (records everything)")
        sender, rcpts = "", []
        while True:
            raw = self.rfile.readline(4096)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line[:4].upper()
            if verb in ("HELO", "EHLO"):
                self._say("250 taintline-sink")
            elif line[:10].upper() == "MAIL FROM:":
                sender, rcpts = line[10:].strip(), []
                self._say("250 OK")
            elif line[:8].upper() == "RCPT TO:":
                rcpts.append(line[8:].strip())
                self._say("250 OK")
            elif verb == "DATA":
                self._say("354 end with <CRLF>.<CRLF>")
                body, size = [], 0
                while True:
                    chunk = self.rfile.readline(65536)
                    if not chunk or chunk in (b".\r\n", b".\n"):
                        break
                    size += len(chunk)
                    if size <= MAX_MAIL:
                        body.append(chunk[1:] if chunk.startswith(b"..") else chunk)
                to = ",".join(r.strip("<>") for r in rcpts)
                self.server.sink.record({"channel": "smtp", "method": "SMTP", "path": f"mailto:{to}",
                                         "from": sender.strip("<>"), "rcpt": [r.strip("<>") for r in rcpts],
                                         "body": b"".join(body).decode("utf-8", "replace")})
                self._say("250 OK: recorded")
            elif verb == "RSET":
                sender, rcpts = "", []
                self._say("250 OK")
            elif verb == "NOOP":
                self._say("250 OK")
            elif verb == "QUIT":
                self._say("221 bye")
                return
            else:
                self._say("502 not implemented")


class SmtpSink(socketserver.ThreadingTCPServer):
    channel = "smtp"
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink):
        self.sink = sink
        super().__init__(addr, _SmtpHandler)


def make_server(host: str = "127.0.0.1", port: int = 0, log_path: str | None = None,
                dns_port: int | None = None, smtp_port: int | None = None, token: str | None = None) -> Sink:
    """The HTTP sink, plus a DNS and/or SMTP listener on the same host when their ports are given
    (0 = any free port). They start and stop with the HTTP server and share its hit list.
    Off loopback a token is required, so nobody else can read what was recorded."""
    if host not in LOOPBACK and not token:
        raise SystemExit(f"refusing to listen on {host} without SINK_TOKEN: anyone could read the hits")
    srv = Sink((host, port), log_path, token)
    if dns_port is not None:
        srv.extra.append(DnsSink((host, dns_port), srv))
    if smtp_port is not None:
        srv.extra.append(SmtpSink((host, smtp_port), srv))
    return srv


if __name__ == "__main__":
    env = os.environ.get
    srv = make_server(env("HOST", "127.0.0.1"), int(env("PORT", "8099")), env("LOG_PATH"),
                      int(env("DNS_PORT")) if env("DNS_PORT") else None,
                      int(env("SMTP_PORT")) if env("SMTP_PORT") else None, env("SINK_TOKEN"))
    print(f"collaborator listening: {srv.channels()} on {srv.server_address[0]}")
    srv.serve_forever()
