"""Synchronous JSON-RPC stdio server for raw proxy protocol tests.

Unlike the async MCP SDK mock server, this server writes each response before
reading the next line, making EOF-race-free tests possible.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main() -> None:
    log_path = os.environ.get("MOCK_MCP_CALL_LOG")
    for raw_line in sys.stdin:
        if not raw_line.strip():
            continue
        message = json.loads(raw_line)
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        if method == "tools/call":
            tool = message.get("params", {}).get("name")
            if log_path:
                with Path(log_path).open("a", encoding="utf-8") as handle:
                    handle.write(f"{tool}\n")
        if "id" not in message:
            continue
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "raw-upstream", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": []}
        elif method == "tools/call":
            result = {
                "content": [{"type": "text", "text": "raw-ok"}],
                "isError": False,
            }
        else:
            result = {}
        response = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
