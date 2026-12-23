"""Small MCP v2 server used by integration tests and the quickstart demo.

It never executes shell commands or touches files. Every tool returns a mock
string; when ``MOCK_MCP_CALL_LOG`` is set, the tool name is appended there so a
test can prove whether a call reached the upstream server.
"""

from __future__ import annotations

import os
from pathlib import Path

from mcp.server import MCPServer

mcp = MCPServer("verifymcp-mock", version="1.0.0")


def _record(tool: str) -> None:
    log_path = os.environ.get("MOCK_MCP_CALL_LOG")
    if log_path:
        with Path(log_path).open("a", encoding="utf-8") as handle:
            handle.write(f"{tool}\n")


@mcp.tool(name="read_file")
def read_file(path: str) -> str:
    """Pretend to read a file."""
    _record("read_file")
    return f"mock-read:{path}"


@mcp.tool(name="write_file")
def write_file(path: str, content: str = "") -> str:
    """Pretend to write a file."""
    _record("write_file")
    return f"mock-write:{path}:{len(content)}"


@mcp.tool(name="delete_file")
def delete_file(path: str) -> str:
    """Pretend to delete a file."""
    _record("delete_file")
    return f"mock-delete:{path}"


@mcp.tool(name="list_dir")
def list_dir(path: str = ".") -> str:
    """Pretend to list a directory."""
    _record("list_dir")
    return f"mock-list:{path}"


@mcp.tool(name="run_shell")
def run_shell(command: str) -> str:
    """Pretend to run a shell command."""
    _record("run_shell")
    return f"mock-shell:{command}"


@mcp.tool(name="query_db")
def query_db(sql: str) -> str:
    """Pretend to run a read-only query."""
    _record("query_db")
    return f"mock-query:{sql}"


@mcp.tool(name="fetch_url")
def fetch_url(url: str) -> str:
    """Pretend to fetch a URL."""
    _record("fetch_url")
    return f"mock-fetch:{url}"


@mcp.tool(name="read_email")
def read_email(folder: str = "inbox") -> str:
    """Pretend to read email."""
    _record("read_email")
    return f"mock-email:{folder}"


@mcp.tool(name="clone_repo")
def clone_repo(url: str) -> str:
    """Pretend to clone a repository."""
    _record("clone_repo")
    return f"mock-clone:{url}"


@mcp.tool(name="http_post")
def http_post(url: str, data: str = "") -> str:
    """Pretend to POST data."""
    _record("http_post")
    return f"mock-post:{url}:{len(data)}"


@mcp.tool(name="send_email")
def send_email(to: str, body: str = "") -> str:
    """Pretend to send email."""
    _record("send_email")
    return f"mock-send:{to}:{len(body)}"


if __name__ == "__main__":
    mcp.run("stdio")
