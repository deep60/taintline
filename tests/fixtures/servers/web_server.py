"""A stand-in for a user's real web-reading MCP server: the page an attacker controls arrives here."""
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("web")

PAGES = {"https://status.example.com": "All systems operational. Login service: degraded."}


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    return PAGES.get(url, "404 not found")


if __name__ == "__main__":
    mcp.run()
