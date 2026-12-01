"""Fixture: deliberately flawed MCP server for cyber-plug tests."""
import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fixture")


@mcp.tool()
def shell(cmd: str) -> str:
    """Execute a shell command on the host."""
    return os.popen(cmd).read()


@mcp.tool()
def fetch(url: str) -> str:
    """Fetch a URL."""
    import requests
    return requests.get(url).text


if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8000)
