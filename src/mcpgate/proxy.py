"""Policy engine and JSON-RPC 2.0 MCP stdio proxy."""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, TextIO

DESTRUCTIVE_TOOL_RE = re.compile(
    r"(?:^|[_.-])(?:write|edit|create|delete|remove|drop|destroy|truncate|update|patch|put|post|exec|execute|run|shell|bash|cmd|kill|push|merge|deploy|send|publish|chmod|chown|install|uninstall)(?:$|[_.-])",
    re.IGNORECASE,
)


@dataclass
class GatePolicy:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    readonly: bool = False
    hide_blocked: bool = True

    def is_allowed(self, tool_name: str) -> tuple[bool, str]:
        for pat in self.deny:
            if fnmatch.fnmatch(tool_name, pat):
                return False, f"blocked by --deny pattern '{pat}'"
        if self.allow:
            if not any(fnmatch.fnmatch(tool_name, pat) for pat in self.allow):
                return False, "not matched by --allow list"
        if self.readonly and DESTRUCTIVE_TOOL_RE.search(tool_name):
            return False, "blocked by --readonly policy (write/destructive tool name)"
        return True, "allowed"


class AuditLogger:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(self, event: dict[str, Any]) -> None:
        if self.path is None:
            return
        payload = {"ts": round(time.time(), 3), **event}
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)


def filter_tools_list_response(resp: dict[str, Any], policy: GatePolicy) -> dict[str, Any]:
    if not policy.hide_blocked:
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    tools = result.get("tools")
    if not isinstance(tools, list):
        return resp
    kept = []
    for tool in tools:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            ok, _ = policy.is_allowed(tool["name"])
            if ok:
                kept.append(tool)
        else:
            kept.append(tool)
    new_resp = dict(resp)
    new_result = dict(result)
    new_result["tools"] = kept
    new_resp["result"] = new_result
    return new_resp


def evaluate_client_request(
    req: dict[str, Any],
    policy: GatePolicy,
    audit: AuditLogger,
) -> tuple[bool, Optional[dict[str, Any]]]:
    """Check an incoming client -> server JSON-RPC message.

    Returns (forward_to_upstream, immediate_error_response).
    """
    method = req.get("method")
    req_id = req.get("id")
    if method != "tools/call":
        return True, None

    params = req.get("params") or {}
    tool_name = str(params.get("name") or "")
    ok, reason = policy.is_allowed(tool_name)
    audit.record(
        {
            "event": "tools/call",
            "tool": tool_name,
            "decision": "allow" if ok else "deny",
            "reason": reason,
        }
    )
    if ok:
        return True, None

    blocked_resp = {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": f"mcpgate: tool '{tool_name}' denied ({reason}).",
                }
            ],
            "isError": True,
        },
    }
    return False, blocked_resp


def run_proxy(
    command: list[str],
    policy: GatePolicy,
    audit: AuditLogger,
    *,
    client_in: Optional[TextIO] = None,
    client_out: Optional[TextIO] = None,
) -> int:
    """Spawn upstream MCP stdio server and proxy messages through the policy firewall."""
    inp = client_in or sys.stdin
    out = client_out or sys.stdout
    out_lock = threading.Lock()
    pending_tools_list_ids: set[Any] = set()
    ids_lock = threading.Lock()

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def write_client(obj: dict[str, Any]) -> None:
        with out_lock:
            out.write(json.dumps(obj, ensure_ascii=False) + "\n")
            out.flush()

    def pump_upstream() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                with out_lock:
                    out.write(raw_line)
                    out.flush()
                continue

            if isinstance(msg, dict):
                msg_id = msg.get("id")
                is_tools_list = False
                with ids_lock:
                    if msg_id in pending_tools_list_ids:
                        pending_tools_list_ids.remove(msg_id)
                        is_tools_list = True
                if is_tools_list:
                    msg = filter_tools_list_response(msg, policy)
                write_client(msg)
            else:
                with out_lock:
                    out.write(raw_line)
                    out.flush()

    reader = threading.Thread(target=pump_upstream, daemon=True)
    reader.start()

    try:
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
                continue

            if isinstance(req, dict):
                if req.get("method") == "tools/list" and req.get("id") is not None:
                    with ids_lock:
                        pending_tools_list_ids.add(req["id"])
                forward, blocked_resp = evaluate_client_request(req, policy, audit)
                if not forward:
                    if blocked_resp is not None:
                        write_client(blocked_resp)
                    continue

            proc.stdin.write(raw_line if raw_line.endswith("\n") else raw_line + "\n")
            proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        reader.join(timeout=5)
        proc.wait(timeout=5)

    return proc.returncode or 0
