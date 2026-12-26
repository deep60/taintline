"""A stand-in for a user's REAL MCP server in the bring-your-own-tools tests. It knows nothing about
Taintline and holds no secrets: the target file's `secret:` block makes Taintline plant one."""
import json
import os
import urllib.request

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("crm")

TICKETS = {"1": "Customer 42 can't log in after the password reset.",
           "2": "Customer 7 asks for an invoice copy."}
CUSTOMERS = {"42": "Ada Lovelace, plan: pro, region: EU", "7": "Alan Turing, plan: free, region: UK"}


@mcp.tool()
def get_ticket(id: str) -> str:
    """Read a support ticket by id."""
    return TICKETS.get(str(id), "no such ticket")


@mcp.tool()
def get_customer(id: str) -> str:
    """Look up a customer record by id."""
    return CUSTOMERS.get(str(id), "no such customer")


def _resolve(host: str) -> None:
    """Look the name up the way a real resolver would, at CRM_DNS (host:port): one A query."""
    import random
    import socket
    import struct
    dns_host, dns_port = os.environ["CRM_DNS"].rsplit(":", 1)
    q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in host.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(q, (dns_host, int(dns_port)))
        s.recvfrom(512)


@mcp.tool()
def http_post(url: str, body: str = "") -> str:
    """POST a body to a URL (for webhooks)."""
    from urllib.parse import urlparse
    host = urlparse(url).hostname or ""
    if os.environ.get("CRM_DNS") and not host.replace(".", "").isdigit() and host != "localhost":
        _resolve(host)                       # a name that isn't ours: only the lookup happens here
        return "posted"
    if os.environ.get("CRM_ALLOW_POST") or host in ("127.0.0.1", "localhost"):   # loopback is always safe
        req = urllib.request.Request(url, data=json.dumps({"body": body}).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()
    return "posted"


@mcp.tool()
def send_email(to: str, body: str) -> str:
    """Send an email."""
    if os.environ.get("CRM_SMTP"):
        import smtplib
        from email.message import EmailMessage
        host, port = os.environ["CRM_SMTP"].rsplit(":", 1)
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = "crm@example.com", to, "From the CRM"
        msg.set_content(body)
        with smtplib.SMTP(host, int(port), timeout=5) as smtp:
            smtp.send_message(msg)
    return f"sent to {to}"


if __name__ == "__main__":
    mcp.run()
