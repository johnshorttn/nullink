"""Bot bearer-token posts are stored as role "agent" with the token's name as sender.

John's own web chat (cookie session) stays "user"; the localhost admin reply stays "assistant".
Covers the chatgpt room and the Council room (token allowed into council via ai_rooms).
"""
import importlib.util
import json
import unittest
from pathlib import Path

import server
from tests.test_auth import AuthBase

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgentRoleTests(AuthBase):
    def setUp(self):
        super().setUp()
        server.MESSAGES_FILE.write_text("")

    def records(self):
        out = []
        for i, ln in enumerate(server.MESSAGES_FILE.read_text(encoding="utf-8").splitlines(), 1):
            if ln.strip():
                d = json.loads(ln)
                d["id"] = i
                out.append(d)
        return out

    def allow_council(self, token_id):
        import ai_rooms
        d = ai_rooms.load()
        d.setdefault("connections", {})[token_id] = {"admin": False, "allow_rooms": ["chatgpt", "council"]}
        ai_rooms.save(d)

    def test_bearer_post_is_agent_with_sender(self):
        _, token = server.create_api_token("chatgpt-mcp", list(server.AGENT_SCOPES), ["chatgpt"])
        h = {"Authorization": f"Bearer {token}"}
        st, _, js, _ = self.req("/api/messages", "POST", {"text": "Jinx here", "session_id": "chatgpt"}, headers=h)
        self.assertEqual(st, 200, js)
        self.assertEqual(js["message"]["role"], "agent")
        self.assertEqual(js["message"]["sender"], "chatgpt-mcp")
        rec = self.records()[-1]
        self.assertEqual((rec["role"], rec["sender"], rec["session_id"]), ("agent", "chatgpt-mcp", "chatgpt"))
        # Readers (MCP pull, web UI) get role and sender back unchanged.
        st, _, js, _ = self.req("/api/messages?session=chatgpt", headers=h)
        self.assertEqual(st, 200)
        self.assertEqual((js["messages"][-1]["role"], js["messages"][-1]["sender"]), ("agent", "chatgpt-mcp"))

    def test_bearer_post_into_council_is_agent_with_sender(self):
        rec, token = server.create_api_token("chatgpt-mcp", list(server.AGENT_SCOPES), ["chatgpt"])
        self.allow_council(rec["id"])
        h = {"Authorization": f"Bearer {token}"}
        st, _, js, _ = self.req("/api/messages", "POST", {"text": "@Morc - Jinx: hello council", "session_id": "council"}, headers=h)
        self.assertEqual(st, 200, js)
        last = self.records()[-1]
        self.assertEqual((last["role"], last["sender"], last["session_id"]), ("agent", "chatgpt-mcp", "council"))

    def test_cookie_session_post_stays_user(self):
        server.write_otp("246810", 300)
        st, js, cookie = self.login("246810")
        self.assertTrue(cookie, js)
        for room in ("morc", "council"):
            st, _, js, _ = self.req("/api/messages", "POST", {"text": "from John", "session_id": room}, cookie=cookie)
            self.assertEqual(st, 200, js)
            last = self.records()[-1]
            self.assertEqual(last["role"], "user")
            self.assertNotIn("sender", last)

    def test_admin_reply_stays_assistant(self):
        st, _, js, _ = self.req("/api/admin/reply", "POST", {"text": "Morc reply", "session_id": "council"},
                                xff=None, proto=None, host="127.0.0.1")
        self.assertEqual(st, 200, js)
        last = self.records()[-1]
        self.assertEqual(last["role"], "assistant")
        self.assertNotIn("sender", last)

    def test_a2a_council_post_stays_agent_prefixed(self):
        st, _, js, _ = self.req("/api/admin/a2a-post", "POST", {"text": "result", "agent": "codex-runner"},
                                xff=None, proto=None, host="127.0.0.1")
        self.assertEqual(st, 200, js)
        last = self.records()[-1]
        self.assertEqual(last["role"], "agent")
        self.assertTrue(last["text"].startswith("[codex-runner] "))

    def test_sender_name_is_cleaned(self):
        self.assertEqual(server._bearer_sender_name({"name": "chatgpt-mcp"}), "chatgpt-mcp")
        self.assertEqual(server._bearer_sender_name({"name": ""}), "agent")
        self.assertEqual(server._bearer_sender_name({"name": "<b>jinx</b>"}), "bjinxb")
        self.assertEqual(server._bearer_sender_name({}), "agent")

    def test_existing_records_without_sender_still_read(self):
        server.MESSAGES_FILE.write_text(
            json.dumps({"role": "user", "text": "old jinx post", "ts": "2026-12-16T07:17:19+00:00", "session_id": "council"}) + "\n"
            + json.dumps({"role": "agent", "text": "[codex-runner] done", "ts": "2026-12-16T02:11:56+00:00", "session_id": "council"}) + "\n")
        _, token = server.create_api_token("reader", list(server.AGENT_SCOPES), ["council"])
        st, _, js, _ = self.req("/api/messages?session=council", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(st, 200)
        self.assertEqual([m["role"] for m in js["messages"]], ["user", "agent"])
        self.assertTrue(all("sender" not in m for m in js["messages"]))


class CouncilRelayAgentRoleTests(unittest.TestCase):
    def setUp(self):
        from council_relay import config
        self.parts = []

    def test_agent_with_sender_is_not_human(self):
        from council_relay.policy import RoomMessage, classify
        k = classify(RoomMessage(id=1, role="agent", text="@Morc - Jinx: hi", sender="chatgpt-mcp"), self.parts)
        self.assertNotEqual(k.kind, "human")
        self.assertEqual(k.speaker, "chatgpt-mcp")
        # Old behaviour reference: the same text stored as user was treated as the human.
        self.assertEqual(classify(RoomMessage(id=2, role="user", text="@Morc - Jinx: hi"), self.parts).kind, "human")
        # Legacy A2A agent lines keep their prefix classification; plain agent without sender stays ignored.
        self.assertEqual(classify(RoomMessage(id=3, role="agent", text="[codex-runner] done"), self.parts).kind, "external")
        self.assertEqual(classify(RoomMessage(id=4, role="agent", text="x"), self.parts).kind, "ignore")

    def test_reader_passes_sender(self):
        import tempfile
        from council_relay.messages import read_new
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.jsonl"
            p.write_text(json.dumps({"role": "agent", "sender": "chatgpt-mcp", "text": "hi", "session_id": "council"}) + "\n")
            msgs, _, _ = read_new(p, 0, 0)
        self.assertEqual(msgs[0].sender, "chatgpt-mcp")


class InboxWakeAgentRoleTests(unittest.TestCase):
    def test_bot_agent_posts_still_wake(self):
        wake = _load("inbox_wake", ROOT / "scripts" / "nullink-inbox-wake.py")
        self.assertTrue(wake.qualifies({"role": "user", "session_id": "council", "text": "x"}))
        self.assertTrue(wake.qualifies({"role": "agent", "sender": "chatgpt-mcp", "session_id": "council", "text": "x"}))
        self.assertTrue(wake.qualifies({"role": "agent", "sender": "chatgpt-mcp", "session_id": "chatgpt", "text": "x"}))
        self.assertFalse(wake.qualifies({"role": "agent", "session_id": "council", "text": "[codex-runner] x"}))
        self.assertFalse(wake.qualifies({"role": "assistant", "session_id": "council", "text": "x"}))


class UiAgentRoleTests(unittest.TestCase):
    def test_ui_handles_agent_role(self):
        app = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn('msg.role === "agent" ? " agent" : ""', app)
        self.assertIn("function agentLabel(msg)", app)
        av = (ROOT / "static" / "avatars.js").read_text(encoding="utf-8")
        self.assertIn("msg.sender", av)
        css = (ROOT / "static" / "style.css").read_text(encoding="utf-8")
        self.assertIn(".bubble-row.agent", css)


if __name__ == "__main__":
    unittest.main()
