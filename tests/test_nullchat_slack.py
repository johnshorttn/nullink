"""Slack agents: one thread per room, delta prompts, signed replies, no spend."""
from __future__ import annotations

import json
import tempfile
import time
import threading
import unittest
from datetime import timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullchat_hub.db import Clock
from nullchat_hub.hub import Hub
from nullchat_hub.server import bind
from nullchat_hub.slack_api import SlackClient, load_slack_tokens, sign_hook
from tests.nullchat_support import FakeAdapter, bot, keys_for, make_settings

TOKEN = "xoxb-test-not-a-real-slack-token"
HOOK = "hook-secret-not-real"


class FakeSlack(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        body = json.loads(raw.decode())
        self.server.seen.append({
            "path": self.path,
            "auth": self.headers.get("Authorization") or "",
            "body": body,
        })
        ts = self.server.next_ts
        self.server.next_ts = str(float(ts) + 1)
        payload = {"ok": True, "ts": ts}
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class SlackHubTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        self.clock = Clock(__import__("datetime").datetime(2026, 12, 12, 18, 0, tzinfo=timezone.utc))
        self.slackd = ThreadingHTTPServer(("127.0.0.1", 0), FakeSlack)
        self.slackd.seen = []
        self.slackd.next_ts = "1000.1"
        threading.Thread(target=self.slackd.serve_forever, daemon=True).start()
        self.token_file = self.path / "morc.token"
        self.token_file.write_text(TOKEN + "\n", encoding="utf-8")
        self.hook_file = self.path / "hook.secret"
        self.hook_file.write_text(HOOK + "\n", encoding="utf-8")
        base = f"http://127.0.0.1:{self.slackd.server_address[1]}/api"
        bots = [bot("morc", "Morc", kind="slack"), bot("claude", "Claude", model="m")]
        cfg = make_settings(
            self.path, bots, {"m": {"in": "1", "out": "5"}},
            slack={
                "channel": "C0TEST",
                "api_base": base,
                "hook_secret_file": str(self.hook_file),
                "tokens": {"morc": {"token_file": str(self.token_file), "user_id": "UMORC"}},
            },
        )
        self.claude = FakeAdapter(text="from claude")
        self.hub = Hub(
            cfg, keys_for(cfg), {"morc": None, "claude": self.claude},
            clock=self.clock, autostart=False, gate_secret="test-gate-secret",
            slack_tokens=load_slack_tokens(cfg), slack_client=SlackClient(base),
        )
        self.httpd = bind(self.hub, "127.0.0.1", 0)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]

    def tearDown(self):
        self.hub.shutting_down = True
        self.hub.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.slackd.shutdown()
        self.slackd.server_close()
        self.tmp.cleanup()

    def _room(self):
        return self.hub.create_room({
            "name": "Ops", "goal": "Keep the day moving.", "members": ["morc", "claude"],
            "daily_cap_usd": "0.50",
        })

    def _reply(self, ts, text, thread_ts="1000.1"):
        body = json.dumps({
            "bot_id": "morc", "channel": "C0TEST", "thread_ts": thread_ts, "ts": ts, "text": text,
        }).encode()
        stamp = str(int(time.time()))
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/api/v1/slack/reply", body=body, headers={
            "Content-Type": "application/json",
            "X-Nullchat-Slack-Timestamp": stamp,
            "X-Nullchat-Slack-Signature": sign_hook(HOOK, stamp, body),
        })
        resp = conn.getresponse()
        payload = json.loads(resp.read().decode() or "{}")
        conn.close()
        return resp.status, payload

    def test_thread_delta_reply_and_no_spend(self):
        room = self._room()
        self.hub.post_message(room["id"], {"text": "@Morc hello"})
        self.hub.pump_until_idle()
        self.assertEqual(len(self.slackd.seen), 1)
        first = self.slackd.seen[0]["body"]
        self.assertEqual(first["channel"], "C0TEST")
        self.assertNotIn("thread_ts", first)
        self.assertIn("<@UMORC>", first["text"])
        self.assertIn("John: @Morc hello", first["text"])
        self.assertNotIn(TOKEN, first["text"])
        self.assertTrue(self.slackd.seen[0]["auth"].endswith(TOKEN))
        self.assertEqual(self.hub.ledger.snapshot(month="2026-12")["month_charged_micros"], 0)
        status, body = self._reply("1000.2", "On it.")
        self.assertEqual(status, 200)
        # No further @mention, so the chain closes. The reply itself is stored.
        self.assertFalse(body["continued"])
        self.assertEqual(body["close_reason"], "idle")
        # Same event again does not insert a second message.
        status, again = self._reply("1000.2", "On it.")
        self.assertEqual(status, 200)
        self.assertTrue(again["replay"])
        self.hub.post_message(room["id"], {"text": "@Morc again please"})
        self.hub.pump_until_idle()
        self.assertEqual(len(self.slackd.seen), 2)
        second = self.slackd.seen[1]["body"]
        self.assertEqual(second["thread_ts"], "1000.1")
        self.assertIn("again please", second["text"])
        self.assertNotIn("hello", second["text"])
        self.assertEqual(self.hub.ledger.snapshot(month="2026-12")["open_reservations"], 0)

    def test_late_reply_is_stored_and_does_not_restart_the_chain(self):
        room = self._room()
        self.hub.post_message(room["id"], {"text": "@Morc start"})
        self.hub.pump_until_idle()
        self.clock.set(self.clock.now() + timedelta(minutes=31))
        status, body = self._reply("1000.2", "@Claude pick this up")
        self.assertEqual(status, 200)
        self.assertFalse(body["continued"])
        self.assertEqual(body["close_reason"], "time_limit")
        self.assertEqual(self.claude.calls, [])
        texts = self.hub.list_messages(room["id"], 0, 20)["messages"]
        self.assertTrue(any(m["speaker"] == "morc" and m["text"] == "@Claude pick this up" for m in texts))
        pending = self.hub.store.read(lambda c: c.execute(
            "SELECT COUNT(*) AS n FROM turns WHERE status='pending'"
        ).fetchone()["n"])
        self.assertEqual(pending, 0)

    def test_bad_signature_and_unknown_thread_are_refused(self):
        room = self._room()
        self.hub.post_message(room["id"], {"text": "@Morc hi"})
        self.hub.pump_until_idle()
        body = json.dumps({
            "bot_id": "morc", "channel": "C0TEST", "thread_ts": "1000.1", "ts": "9.9", "text": "nope",
        }).encode()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/api/v1/slack/reply", body=body, headers={
            "Content-Type": "application/json",
            "X-Nullchat-Slack-Timestamp": "1",
            "X-Nullchat-Slack-Signature": "v0=deadbeef",
        })
        resp = conn.getresponse()
        payload = json.loads(resp.read().decode())
        conn.close()
        self.assertEqual((resp.status, payload["error"]), (401, "bad_signature"))
        status, payload = self._reply("9.9", "orphan", thread_ts="999.1")
        self.assertEqual((status, payload["error"]), (404, "unknown_thread"))
        count = self.hub.store.read(lambda c: c.execute(
            "SELECT COUNT(*) AS n FROM messages WHERE speaker='morc'"
        ).fetchone()["n"])
        self.assertEqual(count, 0)

    def test_fourth_slack_turn_in_an_hour_does_not_post(self):
        room = self._room()
        stamp = __import__("nullchat_hub.db", fromlist=["iso"]).iso(self.clock.now())

        def seed(conn):
            for _ in range(3):
                conn.execute(
                    """
                    INSERT INTO turns (chain_id, room_id, bot_id, cause, status, created_at, started_at, finished_at)
                    VALUES ('chain_seed', ?, 'morc', 'human', 'done', ?, ?, ?)
                    """,
                    (room["id"], stamp, stamp, stamp),
                )
        self.hub.store.transaction(seed)
        before = len(self.slackd.seen)
        self.hub.post_message(room["id"], {"text": "@Morc once more"})
        self.hub.pump_until_idle()
        self.assertEqual(len(self.slackd.seen), before)
        reason = self.hub.store.read(lambda c: c.execute(
            "SELECT skip_reason FROM turns WHERE chain_id != 'chain_seed' ORDER BY id DESC LIMIT 1"
        ).fetchone()["skip_reason"])
        self.assertEqual(reason, "rate_limit")
        self.assertEqual(self.hub.ledger.snapshot(month="2026-12")["month_charged_micros"], 0)


if __name__ == "__main__":
    unittest.main()
