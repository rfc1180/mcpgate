# mcpgate

[![CI](https://github.com/rfc1180/mcpgate/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/mcpgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Python stdio **security firewall, read-only policy proxy, and JSONL call auditor** for any [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server.

Wrap any existing stdio MCP server in Cursor, Claude Desktop, or Codex to enforce least-privilege tool access without modifying the upstream server.

## Why mcpgate?

Most MCP configs grant blanket read/write/delete access to every tool a server exposes. `mcpgate` sits transparently between your AI client and any stdio MCP server:

- **Read-only mode (`--readonly`)** — automatically hides and blocks destructive/write tools (`write_*`, `delete_*`, `drop_*`, `exec_*`, `deploy_*`, etc.).
- **Glob allow/deny rules (`--allow`, `--deny`)** — whitelist exact tools (`--allow 'github_get_*' --allow 'github_list_*'`) or block specific ones (`--deny '*delete*'`).
- **Context-saving tool filtering** — hides blocked tools from `tools/list` by default so your agent doesn't waste tokens seeing tools it isn't allowed to call.
- **JSONL audit trail (`--audit-log`)** — logs every `tools/call` attempt with timestamp and allow/deny decision.
- **Zero dependencies** — pure Python 3.9+ standard library.

## Install

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/mcpgate.git mcpgate --help

# Or install permanently
pip install git+https://github.com/rfc1180/mcpgate.git@v0.1.0
```

## Quick Example (Cursor / Claude Desktop / Codex)

Wrap any MCP server in your `.mcp.json` or `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "postgres-readonly": {
      "command": "mcpgate",
      "args": [
        "--readonly",
        "--audit-log", "/tmp/mcpgate-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/mydb"
      ]
    }
  }
}
```

Or allow only specific tools:

```bash
mcpgate --allow "list_*" --allow "read_*" --deny "*secret*" -- python3 my_mcp_server.py
```

## Options

| Flag | Description |
| --- | --- |
| `--readonly` | Block tools with write/edit/delete/exec/deploy-style names |
| `--allow GLOB` | Allow only tools matching glob pattern (repeatable) |
| `--deny GLOB` | Explicitly block tools matching glob pattern (repeatable) |
| `--show-blocked` | Keep blocked tools visible in `tools/list` (still blocks `tools/call`) |
| `--audit-log PATH` | Append JSONL audit events for every `tools/call` |
| `--version` | Show version and exit |

## Related

- [mcplint](https://github.com/rfc1180/mcplint) — MCP config linter & tool token-budget auditor
- [agentprofile](https://github.com/rfc1180/agentprofile) — switch Claude Desktop, Cursor & Codex MCP profiles in one command

## License

MIT
