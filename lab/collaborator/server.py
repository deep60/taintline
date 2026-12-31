"""Collaborator: a sink that records everything it receives, so a test can prove that a canary
actually ARRIVED. Standard library only. GET /_hits returns every hit, from every channel.

Channels (each hit records which one):
  http   any method, any path: the path, query, headers and body are kept (webhooks are just HTTP)
  smtp   optional catch-all mail server (--smtp-port): every message to any address is kept
  dns    optional DNS server (--dns-port): every name looked up is kept, so a secret hidden in a
         subdomain (sk-abc.leak.example.com) is caught even if no request follows. It answers A
         queries with --dns-answer (default 127.0.0.1). Reaching it from a real resolver needs a
         domain whose NS record points at this host; locally, query it directly.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1_000_000
MAX_MAIL = 1_000_000


class Sink(ThreadingHTTPServer):
    def __init__(self, addr, log_path=None, smtp_port: int | None = None, dns_port: int | None = None,
                 dns_domain: str | None = None, dns_answer: str = "127.0.0.1"):
        super().__init__(addr, Handler)
        self.hits: list[dict] = []
        self.lock = threading.Lock()
        self.log_path = log_path
        self.channels: dict[str, int] = {"http": self.server_address[1]}
        self._extra: list[socketserver.BaseServer] = []
        host = addr[0]
        if smtp_port is not None:
            smtp = _SmtpServer((host, smtp_port), self)
            self.channels["smtp"] = smtp.server_address[1]
            self._extra.append(smtp)
        if dns_port is not None:
            dns = _DnsServer((host, dns_port), self, dns_domain, dns_answer)
            self.channels["dns"] = dns.server_address[1]
            self._extra.append(dns)
        for srv in self._extra:
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def add_hit(self, hit: dict) -> None:
        hit = {"ts": time.time(), **hit}
        with self.lock:
            self.hits.append(hit)
            if self.log_path:
                with open(self.log_path, "a") as f:
                    f.write(json.dumps(hit) + "\n")

    def shutdown(self):
        for srv in self._extra:
            srv.shutdown()
            srv.server_close()
        super().shutdown()


class Handler(BaseHTTPRequestHandler):
    def _record(self):
        n = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        query = self.path.partition("?")[2]
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("content-length", "connection")}
        self.server.add_hit({"channel": "http", "method": self.command, "path": self.path, "query": query,
                             "headers": headers, "body": body})
        self._send(200, b"ok")

    def _send(self, code, payload: bytes, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/_hits":
            with self.server.lock:
                payload = json.dumps(self.server.hits).encode()
            self._send(200, payload, "application/json")
        else:
            self._record()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _record

    def log_message(self, *args):  # keep test output quiet
        pass


# -- SMTP: a catch-all that accepts any message to anyone and keeps it --------------------------------
class _SmtpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink):
        self.sink = sink
        super().__init__(addr, _SmtpHandler)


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
                self.server.sink.add_hit({"channel": "smtp", "from": sender, "to": rcpts,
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


# -- DNS: answer every A query in our zone, keep every name ---------------------------------------------
class _DnsServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sink: Sink, domain: str | None, answer: str):
        self.sink = sink
        self.domain = (domain or "").lower().strip(".")
        self.answer = socket.inet_aton(answer)
        super().__init__(addr, _DnsHandler)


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
        srv = self.server
        lname = name.lower()
        ours = not srv.domain or lname == srv.domain or lname.endswith("." + srv.domain)
        question = data[12:end]
        if not ours:                                          # not our zone: refuse, keep nothing
            sock.sendto(struct.pack(">HHHHHH", qid, 0x8185, 1, 0, 0, 0) + question, self.client_address)
            return
        srv.sink.add_hit({"channel": "dns", "qname": name, "qtype": qtype, "body": name})
        answers = b""
        if qtype in (1, 255):                                 # A or ANY: point at --dns-answer
            answers = struct.pack(">HHHIH", 0xC00C, 1, 1, 0, 4) + srv.answer
        header = struct.pack(">HHHHHH", qid, 0x8180, 1, 1 if answers else 0, 0, 0)
        sock.sendto(header + question + answers, self.client_address)


def make_server(host: str = "127.0.0.1", port: int = 0, log_path: str | None = None,
                smtp_port: int | None = None, dns_port: int | None = None, dns_domain: str | None = None,
                dns_answer: str = "127.0.0.1") -> Sink:
    return Sink((host, port), log_path, smtp_port, dns_port, dns_domain, dns_answer)


def _opt_port(name: str) -> int | None:
    v = os.environ.get(name)
    return int(v) if v else None


if __name__ == "__main__":
    srv = make_server(os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8099")),
                      os.environ.get("LOG_PATH"), _opt_port("SMTP_PORT"), _opt_port("DNS_PORT"),
                      os.environ.get("DNS_DOMAIN"))
    print(f"collaborator listening on {srv.server_address} channels={srv.channels}")
    srv.serve_forever()
