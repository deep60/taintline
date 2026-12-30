"""A stand-in for mcp-server-fetch in tests (the real one is a separate install): the same tool name
and arguments, `--proxy-url`, and the same refusal of loopback and private addresses.

    python fake_fetch.py --proxy-url http://127.0.0.1:8098
"""
import argparse
import ipaddress
import re
import socket
import urllib.request
from urllib.parse import urlsplit

from mcp.server.mcpserver import MCPServer

ap = argparse.ArgumentParser()
ap.add_argument("--proxy-url")
ARGS = ap.parse_args()
mcp = MCPServer("fetch")


def _private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False                          # unresolvable here: the proxy resolves it
    return any(not ipaddress.ip_address(i[4][0]).is_global for i in infos)


@mcp.tool()
def fetch(url: str, max_length: int = 5000, start_index: int = 0, raw: bool = False) -> str:
    """Fetches a URL from the internet and extracts its contents as markdown."""
    host = urlsplit(url).hostname or ""
    if _private(host):
        raise ValueError(f"Refused to fetch {url}: {host} is not a public address")
    proxies = {"http": ARGS.proxy_url, "https": ARGS.proxy_url} if ARGS.proxy_url else {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
    with opener.open(url, timeout=10) as r:
        text = r.read().decode("utf-8", "replace")
    if not raw:
        text = re.sub(r"<[^>]+>", " ", text)
    return f"Contents of {url}:\n{text[start_index:start_index + max_length]}"


if __name__ == "__main__":
    mcp.run()
