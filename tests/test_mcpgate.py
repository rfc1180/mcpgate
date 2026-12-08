import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from mcpgate.proxy import (
    AuditLogger,
    GatePolicy,
    evaluate_client_request,
    filter_tools_list_response,
    run_proxy,
)


class McpGateTests(unittest.TestCase):
    def test_readonly_blocks_destructive_tools(self):
        policy = GatePolicy(readonly=True)
        self.assertTrue(policy.is_allowed("list_tables")[0])
        self.assertTrue(policy.is_allowed("read_file")[0])
        self.assertFalse(policy.is_allowed("delete_file")[0])
        self.assertFalse(policy.is_allowed("exec_sql")[0])
        self.assertFalse(policy.is_allowed("write_record")[0])

    def test_allow_and_deny_precedence(self):
        policy = GatePolicy(allow=["db_*"], deny=["db_drop_*"])
        self.assertTrue(policy.is_allowed("db_select")[0])
        self.assertFalse(policy.is_allowed("db_drop_table")[0])
        self.assertFalse(policy.is_allowed("shell_exec")[0])

    def test_filter_tools_list_hides_blocked_tools(self):
        policy = GatePolicy(readonly=True)
        resp = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {"name": "get_user", "description": "Read user"},
                    {"name": "delete_user", "description": "Delete user"},
                ]
            },
        }
        filtered = filter_tools_list_response(resp, policy)
        names = [t["name"] for t in filtered["result"]["tools"]]
        self.assertEqual(names, ["get_user"])

    def test_audit_log_records_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            audit = AuditLogger(log_path)
            policy = GatePolicy(readonly=True)
            ok, resp = evaluate_client_request(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "drop_table"}},
                policy,
                audit,
            )
            self.assertFalse(ok)
            self.assertTrue(resp["result"]["isError"])
            rows = [json.loads(l) for l in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(rows[0]["tool"], "drop_table")
            self.assertEqual(rows[0]["decision"], "deny")

    def test_end_to_end_stdio_proxy_with_real_subprocess(self):
        mock_server = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "  req = json.loads(line)\n"
            "  m = req.get('method')\n"
            "  if m == 'tools/list':\n"
            "    resp = {'jsonrpc':'2.0','id':req['id'],'result':{'tools':[{'name':'read_doc'},{'name':'delete_doc'}]}}\n"
            "  elif m == 'tools/call':\n"
            "    resp = {'jsonrpc':'2.0','id':req['id'],'result':{'content':[{'type':'text','text':'ok:'+req['params']['name']}],'isError':False}}\n"
            "  else:\n"
            "    resp = {'jsonrpc':'2.0','id':req['id'],'result':{}}\n"
            "  print(json.dumps(resp), flush=True)\n"
        )
        client_msgs = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_doc"}}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_doc"}}),
            ]
        ) + "\n"
        out = io.StringIO()
        code = run_proxy(
            [sys.executable, "-c", mock_server],
            GatePolicy(readonly=True),
            AuditLogger(None),
            client_in=io.StringIO(client_msgs),
            client_out=out,
        )
        self.assertEqual(code, 0)
        resps = {r["id"]: r for r in (json.loads(l) for l in out.getvalue().splitlines() if l.strip())}
        self.assertEqual([t["name"] for t in resps[1]["result"]["tools"]], ["read_doc"])
        self.assertEqual(resps[2]["result"]["content"][0]["text"], "ok:read_doc")
        self.assertTrue(resps[3]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
