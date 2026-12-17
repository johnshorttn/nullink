import hashlib
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("NULLINK_TOKEN", "nlk_test_token")

import finance_client
import master_gateway
import mcp_http_server
import oauth_gateway

FIN_TOKEN = "finance-bot-token-" + "x" * 24
MORC_CALLER = "morc-finance-caller-" + "y" * 24
GUEST_CALLER = "guest-finance-caller-" + "z" * 24
OFF_CALLER = "disabled-finance-caller-" + "w" * 24


class FakeFinance(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *args):
        pass

    def _reply(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        FakeFinance.calls.append({
            "method": self.command, "path": self.path, "auth": self.headers.get("Authorization"),
            "host": self.headers.get("Host"), "origin": self.headers.get("Origin"),
            "csrf": self.headers.get("X-Finance-Request"), "ctype": self.headers.get("Content-Type"), "body": body,
        })
        if self.path.startswith("/api/db/execute") and b"DROP" in body:
            data, status = {"error": "statement 1: DatabaseError: not authorized"}, 400
        else:
            data, status = {"ok": True, "path": self.path}, 200
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _reply
    do_POST = _reply


def rpc(method, params=None, rid=1):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


class FinanceMcpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        d = Path(cls.dir.name)
        (d / "token").write_text(FIN_TOKEN + "\n")
        (d / "callers.json").write_text(json.dumps({"callers": {
            "morc": {"sha256": hashlib.sha256(MORC_CALLER.encode()).hexdigest()},
            "guest": {"sha256": hashlib.sha256(GUEST_CALLER.encode()).hexdigest()},
            "jinx": {"sha256": hashlib.sha256(OFF_CALLER.encode()).hexdigest(), "enabled": False},
        }}))
        cls.fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeFinance)
        threading.Thread(target=cls.fake.serve_forever, daemon=True).start()
        cls.env = {"FINANCE_URL": f"http://127.0.0.1:{cls.fake.server_port}", "FINANCE_TOKEN_FILE": str(d / "token"),
                   "FINANCE_MCP_CALLERS_FILE": str(d / "callers.json")}
        cls.old_env = {k: os.environ.get(k) for k in cls.env}
        os.environ.update(cls.env)
        cls.old_token = mcp_http_server.adapter.TOKEN
        mcp_http_server.adapter.TOKEN = "nlk_test_token"
        cls.gw = ThreadingHTTPServer(("127.0.0.1", 0), mcp_http_server.MCPHandler)
        threading.Thread(target=cls.gw.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.gw.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.gw.shutdown(); cls.gw.server_close()
        cls.fake.shutdown(); cls.fake.server_close()
        mcp_http_server.adapter.TOKEN = cls.old_token
        for k, v in cls.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        cls.dir.cleanup()

    def setUp(self):
        FakeFinance.calls = []

    def post(self, payload, token):
        req = urllib.request.Request(self.base, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "Authorization": "Bearer " + token})
        with urllib.request.urlopen(req) as resp:
            return json.load(resp)

    def status(self, payload, token):
        try:
            self.post(payload, token)
            return 200
        except urllib.error.HTTPError as exc:
            exc.close()
            return exc.code

    def names(self, token):
        return {t["name"] for t in self.post(rpc("tools/list"), token)["result"]["tools"]}

    def call(self, token, name, arguments):
        return self.post(rpc("tools/call", {"name": name, "arguments": arguments}), token)["result"]

    def test_static_chatgpt_token_gets_no_finance_tools(self):
        names = self.names("nlk_test_token")
        self.assertIn("nullink_send_message", names)
        self.assertFalse(any(n.startswith("finance_") for n in names))
        res = self.call("nlk_test_token", "finance_db_query", {"sql": "SELECT 1"})
        self.assertTrue(res["isError"]); self.assertIn("Unknown tool", res["content"][0]["text"])
        self.assertEqual(FakeFinance.calls, [])

    def test_morc_caller_gets_finance_tools_only(self):
        names = self.names(MORC_CALLER)
        self.assertEqual(names, set(finance_client.TOOL_NAMES))
        res = self.call(MORC_CALLER, "nullink_send_message", {"text": "hi"})
        self.assertTrue(res["isError"]); self.assertIn("Unknown tool", res["content"][0]["text"])
        res = self.call(MORC_CALLER, "finance_db_query", {"sql": "SELECT ?", "params": [1], "limit": 5})
        self.assertFalse(res["isError"], res)
        call = FakeFinance.calls[-1]
        self.assertEqual((call["method"], call["path"]), ("POST", "/api/db/query"))
        self.assertEqual(call["auth"], "Bearer " + FIN_TOKEN)
        self.assertEqual((call["host"], call["origin"], call["csrf"]), ("finance.nullverse.cloud", "https://finance.nullverse.cloud", "1"))
        self.assertEqual(json.loads(call["body"]), {"sql": "SELECT ?", "params": [1], "limit": 5})
        self.assertNotIn(FIN_TOKEN, json.dumps(res))

    def test_unlisted_guest_disabled_and_invalid_tokens_are_denied(self):
        for token in (GUEST_CALLER, OFF_CALLER, "not-a-real-token-" + "q" * 20, ""):
            self.assertEqual(self.status(rpc("tools/list"), token), 401, token[:6])
        self.assertEqual(FakeFinance.calls, [])

    def test_jinx_oauth_chatgpt_session_gets_finance_plus_base_tools(self):
        handler = oauth_gateway.Handler.__new__(oauth_gateway.Handler)
        handler.headers = {"Authorization": "Bearer " + MORC_CALLER}
        handler.tool_sessions = lambda: ["chatgpt"]
        self.assertEqual(handler.finance_principal(), ("jinx", False))
        handler.tool_sessions = lambda: []
        self.assertEqual(handler.finance_principal(), (None, False))  # OAuth/master never accept static finance callers
        mcp_http_server.bind_sessions(["chatgpt"]); mcp_http_server.bind_finance("jinx")
        try:
            names = {t["name"] for t in mcp_http_server.visible_tools()}
            res = mcp_http_server.handle_message(rpc("tools/call", {"name": "finance_payroll_csv_preview",
                                                                     "arguments": {"files": {"paychecks.csv": "a\n"}}}))
            dele = mcp_http_server.handle_message(rpc("tools/call", {"name": "finance_payroll_csv_delete", "arguments": {"pay_date": "2026-13-01x"}}))
        finally:
            mcp_http_server.bind_sessions(()); mcp_http_server.bind_finance(None)
        self.assertTrue(set(finance_client.TOOL_NAMES) <= names)
        self.assertIn("nullink_send_message", names)
        self.assertFalse(res["result"]["isError"], res)
        self.assertEqual(FakeFinance.calls[-1]["path"], "/api/payroll/csv/preview")
        self.assertTrue(dele["result"]["isError"])

    def test_master_handler_never_binds_finance(self):
        self.assertFalse(master_gateway.MasterHandler.static_finance_callers)
        handler = master_gateway.MasterHandler.__new__(master_gateway.MasterHandler)
        handler.headers = {"Authorization": "Bearer " + MORC_CALLER}
        self.assertEqual(handler.finance_principal(), (None, False))
        self.assertEqual(finance_client.tool_specs(None), [])
        self.assertEqual(finance_client.tool_specs("guest"), [])
        with self.assertRaises(ValueError):
            finance_client.call_tool("finance_whoami", {}, "guest")

    def test_argument_validation_and_error_passthrough(self):
        res = self.call(MORC_CALLER, "finance_db_execute", {"sql": "x", "statements": [{"sql": "y"}]})
        self.assertTrue(res["isError"])
        res = self.call(MORC_CALLER, "finance_paychecks", {"year": "20x6"})
        self.assertTrue(res["isError"])
        res = self.call(MORC_CALLER, "finance_whoami", {"extra": 1})
        self.assertTrue(res["isError"])
        self.assertEqual(FakeFinance.calls, [])
        res = self.call(MORC_CALLER, "finance_db_execute", {"sql": "DROP TABLE paychecks"})
        self.assertTrue(res["isError"])
        self.assertIn("finance API 400: statement 1: DatabaseError: not authorized", res["content"][0]["text"])
        res = self.call(MORC_CALLER, "finance_import_transactions_preview", {"csv": "date,description,amount,account\n"})
        self.assertEqual(FakeFinance.calls[-1]["ctype"], "text/csv")
        res = self.call(MORC_CALLER, "finance_paychecks", {"year": "2026"})
        self.assertEqual(FakeFinance.calls[-1]["path"], "/api/payroll/csv/paychecks?year=2026")

    def test_non_loopback_url_and_missing_token_hide_or_refuse(self):
        old = os.environ["FINANCE_URL"]
        os.environ["FINANCE_URL"] = "http://203.0.113.9:18926"
        try:
            with self.assertRaisesRegex(ValueError, "loopback"):
                finance_client.call_tool("finance_whoami", {}, "morc")
        finally:
            os.environ["FINANCE_URL"] = old
        old_tok = os.environ["FINANCE_TOKEN_FILE"]
        os.environ["FINANCE_TOKEN_FILE"] = "/nonexistent/finance-token"
        try:
            self.assertEqual(finance_client.tool_specs("jinx"), [])
        finally:
            os.environ["FINANCE_TOKEN_FILE"] = old_tok


if __name__ == "__main__":
    unittest.main()
