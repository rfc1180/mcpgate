"""CLI entrypoint for mcpgate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .proxy import AuditLogger, GatePolicy, run_proxy


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpgate",
        description=(
            "Zero-dependency MCP stdio firewall, read-only policy proxy, and JSONL call auditor. "
            "Wrap any stdio MCP server: mcpgate --readonly -- <server-cmd> [args...]"
        ),
    )
    p.add_argument(
        "--readonly",
        action="store_true",
        help="Block tools with write/edit/delete/exec/deploy-style names",
    )
    p.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="GLOB",
        help="Allow only tools matching glob pattern (repeatable, e.g. --allow 'read_*')",
    )
    p.add_argument(
        "--deny",
        action="append",
        default=[],
        metavar="GLOB",
        help="Explicitly block tools matching glob pattern (repeatable, e.g. --deny '*delete*')",
    )
    p.add_argument(
        "--show-blocked",
        action="store_true",
        help="Keep blocked tools visible in tools/list (still blocks tools/call)",
    )
    p.add_argument(
        "--audit-log",
        metavar="PATH",
        help="Append JSONL audit events for every tools/call to this file",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    p.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command (prefix with '--')",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.print_usage(sys.stderr)
        print("mcpgate: error: specify an upstream MCP server command after '--'", file=sys.stderr)
        return 2

    policy = GatePolicy(
        allow=args.allow,
        deny=args.deny,
        readonly=args.readonly,
        hide_blocked=not args.show_blocked,
    )
    audit = AuditLogger(Path(args.audit_log) if args.audit_log else None)
    return run_proxy(cmd, policy, audit)


if __name__ == "__main__":
    raise SystemExit(main())
