# verifymcp

A deterministic, fail-closed verification proxy for Model Context Protocol (MCP) tool calls.

`verifymcp` sits between an MCP client and MCP server. It applies policy before forwarding a tool call, fails closed on uncertainty, and signs every decision into a tamper-evident audit trail. No LLM is in the decision loop.

## Requirements

Python 3.11+, `uv`, and a supported platform for the installed dependencies. The default policy and the bundled mock server run without external services.

## Install and quickstart

```bash
uv sync --extra dev

# Evaluate a hypothetical call without contacting a server.
uv run verifymcp check-call \
  --tool read_file \
  --arguments '{"path":"../../../etc/passwd"}'

# Proxy a stdio MCP server.
uv run verifymcp run \
  --policy policies/default.yaml \
  --workspace "$PWD" \
  --audit-dir ./audit \
  -- python examples/mock_mcp_server.py
```

For a one-command drop-in that discovers the server, synthesizes and audits a policy, then starts the proxy:

```bash
uv run verifymcp autopilot --workspace "$PWD" --audit-dir ./audit \
  -- python examples/mock_mcp_server.py
```

`autopilot` and `run` both speak standard MCP over stdio, so they work with any MCP-speaking LLM, harness, or editor. `run-http` provides the same gate for streamable-HTTP clients.

MCP client configuration for the bundled mock server:

```json
{
  "mcpServers": {
    "verifymcp-demo": {
      "command": "uv",
      "args": [
        "run",
        "verifymcp",
        "run",
        "--policy", "/absolute/path/to/verifymcp/policies/default.yaml",
        "--workspace", "/absolute/path/to/verifymcp",
        "--audit-dir", "/absolute/path/to/verifymcp/audit",
        "--", "python", "/absolute/path/to/verifymcp/examples/mock_mcp_server.py"
      ]
    }
  }
}
```

For streamable HTTP:

```bash
uv run verifymcp run-http \
  --policy policies/default.yaml \
  --upstream-url http://127.0.0.1:3000/mcp \
  --host 127.0.0.1 --port 8787
```

The HTTP proxy binds to loopback by default. It refuses non-loopback binds unless `--allow-public-bind` is supplied.

## Commands

| Command | Purpose |
|---|---|
| `verifymcp run --policy P -- <command>` | Transparent stdio proxy |
| `verifymcp run-http --upstream-url URL --policy P` | Streamable-HTTP proxy |
| `verifymcp verify-receipts audit/receipts.jsonl` | Verify signatures, hash chain, and signed head offline |
| `verifymcp keygen --out audit` | Create an Ed25519 signing keypair |
| `verifymcp check-policy --policy P [--json]` | Validate a policy and print its digest |
| `verifymcp check-call --tool T --arguments JSON` | Evaluate a call locally |
| `verifymcp discover --output P -- <mcp-command>` | List server tools, synthesize a policy, and self-audit it locally |
| `verifymcp autopilot --audit-dir D -- <mcp-command>` | Discover, audit, and immediately proxy a stdio MCP server |
| `verifymcp --version` | Print version |

Run `uv run verifymcp <command> --help` for options.

## Verification

```bash
uv run pytest -q
./scripts/verify.sh
```

`scripts/verify.sh` runs formatting, lint, strict type checks, tests, the benchmark suite, and offline receipt verification. The repository deliberately keeps the evaluation harness separate from the runtime.

## Security boundary

`verifymcp` is an application-layer policy gate, not an OS sandbox. It does not replace filesystem permissions, database roles, containers, or network isolation, and it cannot make arbitrary interpreter code safe. Operators should combine it with least-privilege execution environments. Receipts use a local Ed25519 signing key by default; protect that key or supply a protected `--signing-key` path. Taint state is in memory and resets when the proxy restarts. Only `tools/call` is policy-checked; other MCP methods pass through.

## License

Copyright (c) 2026 verifymcp Engineering. All rights reserved.

No part of this software, its source code, or its associated files may be copied, modified, distributed, published, sublicensed, sold, or used to train or develop machine-learning models without prior written permission from the copyright holder. The software is provided "as is" without warranty of any kind. See [LICENSE](LICENSE).
