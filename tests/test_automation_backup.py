import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("NULLINK_TOKEN", "nlk_test_token")

import automation_backup
import master_gateway
import mcp_http_server
import oauth_gateway


SECRET_VALUE = "sk-live-abcdefghijklmnopqrstuvwxyz012345"
PROSE_PROMPT = "Remind me to rotate the password and API token before Friday, and mention the bearer badge at the door."


def sample_payload(**overrides):
    item = {
        "id": "auto_1",
        "title": "Morning brief",
        "prompt": PROSE_PROMPT,
        "schedule": "FREQ=DAILY;BYHOUR=8",
        "timezone": "America/New_York",
        "enabled": True,
        "trigger_type": "schedule",
        "trigger_metadata": None,
        "is_subscription": False,
        "library_ref": None,
        "exported_at": "2026-12-29T12:00:00Z",
    }
    item.update(overrides)
    return json.dumps({"automations": [item], "exported_at": "2026-12-29T12:00:00Z"}, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class BackupTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.store = self.dir / "backups"
        self.key = self.dir / "aes256.key"
        self.key.write_bytes(bytes(range(32)))
        os.chmod(self.key, 0o600)
        self._old = {name: os.environ.get(name) for name in (
            "AUTOMATION_BACKUP_DIR", "AUTOMATION_BACKUP_KEY_FILE", "AUTOMATION_BACKUP_AUDIT")}
        os.environ["AUTOMATION_BACKUP_DIR"] = str(self.store)
        os.environ["AUTOMATION_BACKUP_KEY_FILE"] = str(self.key)
        os.environ["AUTOMATION_BACKUP_AUDIT"] = str(self.store / "audit.jsonl")
        mcp_http_server.bind_sessions(())
        mcp_http_server.bind_finance(None)
        self.addCleanup(self._restore)

    def _restore(self):
        mcp_http_server.bind_sessions(())
        mcp_http_server.bind_finance(None)
        for name, value in self._old.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def put(self, payload=None, set_name="chatgpt", note="nightly"):
        payload = sample_payload() if payload is None else payload
        return automation_backup.put_backup(set_name, payload, sha256_text(payload), note)

    def owner_call(self, name, arguments):
        mcp_http_server.bind_sessions(["chatgpt"])
        try:
            return mcp_http_server.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            })
        finally:
            mcp_http_server.bind_sessions(())


class RoundTripTests(BackupTestCase):
    def test_round_trip_list_get_verify(self):
        payload = sample_payload()
        stored = self.put(payload)
        self.assertEqual(stored["sha256"], sha256_text(payload))
        self.assertEqual(stored["item_count"], 1)
        self.assertTrue(stored["version_id"])
        listed = automation_backup.list_backups("chatgpt")
        self.assertEqual(len(listed["versions"]), 1)
        meta = listed["versions"][0]
        self.assertEqual(meta["version_id"], stored["version_id"])
        self.assertEqual(meta["sha256"], stored["sha256"])
        self.assertEqual(meta["item_count"], 1)
        self.assertEqual(meta["note"], "nightly")
        self.assertNotIn("payload_json", meta)
        got = automation_backup.get_backup("chatgpt", stored["version_id"])
        self.assertEqual(got["payload_json"], payload)
        self.assertEqual(got["sha256"], stored["sha256"])
        verified = automation_backup.verify_backup("chatgpt", stored["version_id"])
        self.assertEqual(verified, {"ok": True, "sha256": stored["sha256"], "item_count": 1, "missing_fields": []})
        path = self.store / "chatgpt" / f"{stored['version_id']}.json.enc"
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.store / "chatgpt").stat().st_mode), 0o700)
        self.assertNotIn(payload.encode(), path.read_bytes())
        listed_call = automation_backup.call_tool("automation_backup_list", {"set_name": "chatgpt"})
        self.assertEqual(listed_call["versions"][0]["version_id"], stored["version_id"])
        audit = (self.store / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("automation_backup_list", audit)
        self.assertNotIn(PROSE_PROMPT, audit)
        self.assertNotIn(payload, audit)

    def test_optional_fields_may_be_absent_or_null(self):
        payload = json.dumps({"automations": [{"id": "a", "title": "T", "prompt": "P", "schedule": None}]})
        stored = self.put(payload)
        self.assertEqual(stored["item_count"], 1)
        self.assertTrue(automation_backup.verify_backup("chatgpt", stored["version_id"])["ok"])

    def test_immutability_writes_a_new_version(self):
        first = self.put(sample_payload(title="One"))
        path = self.store / "chatgpt" / f"{first['version_id']}.json.enc"
        before = path.read_bytes()
        second = self.put(sample_payload(title="Two"))
        self.assertNotEqual(first["version_id"], second["version_id"])
        self.assertEqual(path.read_bytes(), before)
        listed = automation_backup.list_backups("chatgpt")
        self.assertEqual({item["version_id"] for item in listed["versions"]},
                         {first["version_id"], second["version_id"]})
        self.assertEqual(automation_backup.get_backup("chatgpt", first["version_id"])["payload_json"],
                         sample_payload(title="One"))


class RejectionTests(BackupTestCase):
    def test_checksum_mismatch_is_rejected(self):
        payload = sample_payload()
        with self.assertRaises(automation_backup.BackupError) as caught:
            automation_backup.put_backup("chatgpt", payload, "0" * 64)
        self.assertEqual(str(caught.exception), automation_backup.CHECKSUM_MISMATCH)
        self.assertFalse((self.store / "chatgpt").exists())

    def test_schema_requires_id_title_prompt(self):
        payload = json.dumps({"automations": [{"id": "a", "title": "T"}]})
        with self.assertRaises(automation_backup.BackupError) as caught:
            automation_backup.put_backup("chatgpt", payload, sha256_text(payload))
        self.assertEqual(str(caught.exception), automation_backup.SCHEMA_FAILED)

    def test_credential_fields_and_formats_are_rejected_without_echo(self):
        cases = [
            sample_payload(trigger_metadata={"api_key": SECRET_VALUE}),
            sample_payload(prompt="Use this key " + SECRET_VALUE),
            sample_payload(prompt="token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123signaturexx"),
            sample_payload(prompt="-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"),
            sample_payload(prompt="POST https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"),
            sample_payload(prompt="https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz"),
            sample_payload(prompt="https://example.com/hook?secret=supersecretvalue"),
            sample_payload(prompt="https://example.com/hook?key=aabbccddeeff00112233445566778899"),
        ]
        for payload in cases:
            with self.assertRaises(automation_backup.BackupError) as caught:
                automation_backup.put_backup("chatgpt", payload, sha256_text(payload))
            self.assertEqual(str(caught.exception), automation_backup.CREDENTIALS)
            self.assertNotIn(SECRET_VALUE, str(caught.exception))
            self.assertNotIn("supersecretvalue", str(caught.exception))
            self.assertNotIn("PRIVATE KEY", str(caught.exception))

    def test_prompt_prose_mentioning_token_or_password_is_accepted(self):
        payload = sample_payload(prompt=PROSE_PROMPT)
        stored = self.put(payload)
        self.assertEqual(automation_backup.get_backup("chatgpt", stored["version_id"])["payload_json"], payload)

    def test_harmless_url_query_key_is_accepted(self):
        payload = sample_payload(prompt="Search https://www.google.com/search?key=weather+today for the forecast.")
        stored = self.put(payload)
        self.assertEqual(automation_backup.get_backup("chatgpt", stored["version_id"])["payload_json"], payload)
        self.assertFalse(automation_backup._url_has_secret("https://www.google.com/search?key=weather+today"))
        self.assertTrue(automation_backup._url_has_secret("https://example.com/hook?secret=supersecretvalue"))

    def test_path_traversal_is_rejected(self):
        payload = sample_payload()
        digest = sha256_text(payload)
        for set_name in ("../etc", "..", "foo/bar", "/tmp/x", "a" * 65, ""):
            with self.assertRaises(automation_backup.BackupError):
                automation_backup.put_backup(set_name, payload, digest)
        stored = self.put(payload)
        for version_id in ("../" + stored["version_id"], "..", stored["version_id"] + "/../x",
                           "/etc/passwd", "not-a-version"):
            with self.assertRaises(automation_backup.BackupError):
                automation_backup.get_backup("chatgpt", version_id)
        self.assertFalse((self.dir / "etc").exists())


class AccessAndLimitTests(BackupTestCase):
    def test_static_gateway_hides_and_rejects_backup_tools(self):
        mcp_http_server.adapter.TOKEN = "nlk_test_token"
        server = ThreadingHTTPServer(("127.0.0.1", 0), mcp_http_server.MCPHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}/mcp"

        def post(payload):
            req = urllib.request.Request(base, data=json.dumps(payload).encode(), method="POST",
                                         headers={"Content-Type": "application/json",
                                                  "Authorization": "Bearer nlk_test_token"})
            with urllib.request.urlopen(req) as resp:
                return json.load(resp)

        names = {tool["name"] for tool in post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        self.assertFalse(any(name.startswith("automation_backup_") for name in names))
        result = post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "automation_backup_list", "arguments": {"set_name": "chatgpt"}}})
        self.assertTrue(result["result"]["isError"])
        self.assertIn("Unknown tool", result["result"]["content"][0]["text"])

    def test_owner_session_sees_tools_other_sessions_do_not(self):
        mcp_http_server.bind_sessions(["chatgpt"])
        try:
            names = {tool["name"] for tool in mcp_http_server.visible_tools()}
        finally:
            mcp_http_server.bind_sessions(())
        self.assertTrue(automation_backup.TOOL_NAMES <= names)
        mcp_http_server.bind_sessions([])
        names = {tool["name"] for tool in mcp_http_server.visible_tools()}
        self.assertFalse(any(name.startswith("automation_backup_") for name in names))
        handler = master_gateway.MasterHandler.__new__(master_gateway.MasterHandler)
        self.assertEqual(handler.tool_sessions(), [])
        oauth = oauth_gateway.Handler.__new__(oauth_gateway.Handler)
        oauth.headers = {"Authorization": "Bearer nope"}
        oauth.server = type("S", (), {"oauth": type("O", (), {"access_redirect_host": staticmethod(lambda token: None)})()})()
        self.assertEqual(oauth.tool_sessions(), [])

    def test_finance_only_caller_does_not_see_backup_tools(self):
        mcp_http_server.bind_finance("morc", True)
        try:
            names = {tool["name"] for tool in mcp_http_server.visible_tools()}
        finally:
            mcp_http_server.bind_finance(None)
        self.assertFalse(any(name.startswith("automation_backup_") for name in names))
        mcp_http_server.bind_sessions(["chatgpt"])
        mcp_http_server.bind_finance("morc", True)
        try:
            result = mcp_http_server.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "automation_backup_list", "arguments": {"set_name": "chatgpt"}},
            })
        finally:
            mcp_http_server.bind_sessions(())
            mcp_http_server.bind_finance(None)
        self.assertTrue(result["result"]["isError"])
        self.assertIn("Unknown tool", result["result"]["content"][0]["text"])

    def test_rate_limit_twenty_writes_per_day(self):
        payload = sample_payload()
        for _ in range(20):
            self.put(payload)
        with self.assertRaises(automation_backup.BackupError) as caught:
            self.put(payload)
        self.assertEqual(str(caught.exception), automation_backup.RATE_LIMIT)
        self.assertEqual(len(automation_backup.list_backups("chatgpt")["versions"]), 20)

    def test_missing_key_fails_closed_without_breaking_other_tools(self):
        os.environ["AUTOMATION_BACKUP_KEY_FILE"] = str(self.dir / "missing.key")
        payload = sample_payload()
        with self.assertRaises(automation_backup.BackupError) as caught:
            automation_backup.put_backup("chatgpt", payload, sha256_text(payload))
        self.assertEqual(str(caught.exception), automation_backup.NOT_CONFIGURED)
        mcp_http_server.bind_sessions(["chatgpt"])
        try:
            listed = mcp_http_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            ping = mcp_http_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            failed = mcp_http_server.handle_message({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "automation_backup_put",
                           "arguments": {"set_name": "chatgpt", "payload_json": payload, "sha256": sha256_text(payload)}},
            })
        finally:
            mcp_http_server.bind_sessions(())
        names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertIn("nullink_health", names)
        self.assertEqual(ping["result"], {})
        self.assertTrue(failed["result"]["isError"])
        self.assertEqual(failed["result"]["content"][0]["text"], automation_backup.NOT_CONFIGURED)

    def test_owner_mcp_round_trip(self):
        payload = sample_payload()
        put = self.owner_call("automation_backup_put", {
            "set_name": "chatgpt", "payload_json": payload, "sha256": sha256_text(payload), "note": "mcp",
        })
        self.assertFalse(put["result"]["isError"], put)
        stored = json.loads(put["result"]["content"][0]["text"])
        got = self.owner_call("automation_backup_get", {"set_name": "chatgpt", "version_id": stored["version_id"]})
        body = json.loads(got["result"]["content"][0]["text"])
        self.assertEqual(body["payload_json"], payload)
        verify = self.owner_call("automation_backup_verify", {"set_name": "chatgpt", "version_id": stored["version_id"]})
        self.assertTrue(json.loads(verify["result"]["content"][0]["text"])["ok"])


if __name__ == "__main__":
    unittest.main()
