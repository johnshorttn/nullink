"""HTTP API: gate secret, cursor, SSE, live cost, cap pause, reconcile."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from datetime import timezone
from http.client import HTTPConnection
from pathlib import Path

from nullchat_hub.db import Clock
from nullchat_hub.hub import Hub, cap_text
from nullchat_hub.server import bind
from tests.nullchat_support import FakeAdapter, bot, keys_for, make_settings

GATE = "test-gate-secret"


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock(__import__("datetime").datetime(2026, 12, 12, 16, 0, tzinfo=timezone.utc))
        self.adapter = FakeAdapter(text="hello from claude", usage=(2, 2))
        bots = [bot("claude", "Claude", model="m", persona="Careful.")]
        cfg = make_settings(
            Path(self.tmp.name), bots, {"m": {"in": "0", "out": "1"}},
            monthly_cap_usd="25.00", room_daily_cap_usd="0.50",
        )
        self.hub = Hub(cfg, keys_for(cfg), {"claude": self.adapter}, clock=self.clock,
                       autostart=False, gate_secret=GATE)
        self.httpd = bind(self.hub, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    def tearDown(self):
        self.hub.shutting_down = True
        self.hub.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, raw=False):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        data = None if body is None else json.dumps(body)
        hdrs = {}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        if headers is not None:
            hdrs.update(headers)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        if raw:
            return resp.status, payload
        try:
            parsed = json.loads(payload.decode()) if payload else {}
        except json.JSONDecodeError:
            parsed = {}
        return resp.status, parsed

    def auth(self, extra=None):
        hdrs = {"X-Nullchat-Gate": GATE, "X-Nullchat-User": "john", "X-Nullchat-Kind": "admin"}
        if extra:
            hdrs.update(extra)
        return hdrs

    def test_secret_required_and_health_is_empty(self):
        status, body = self.req("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "service": "nullchat-hub"})
        status, body = self.req("GET", "/api/v1/rooms")
        self.assertEqual(status, 401)
        status, body = self.req("GET", "/api/v1/rooms", headers={
            "X-Nullchat-Gate": "wrong-secret", "X-Nullchat-User": "john", "X-Nullchat-Kind": "admin",
        })
        self.assertEqual(status, 401)
        status, body = self.req("GET", "/api/v1/roster", headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(body["bots"][0]["id"], "claude")
        self.assertNotIn("key_file", body["bots"][0])
        with self.assertRaises(SystemExit):
            bind(self.hub, "0.0.0.0", 9)

    def test_messages_cursor_idempotency_sse_and_live_cost(self):
        held = {}

        def during_call(_ctx):
            held["open"] = self.hub.ledger.snapshot(month="2026-12")["month_open_micros"]

        self.adapter.on_send = during_call
        status, room = self.req("POST", "/api/v1/rooms", {
            "name": "Plan", "goal": "Keep the month under twenty-five dollars.", "members": ["claude"],
        }, headers=self.auth())
        self.assertEqual(status, 201)
        self.assertEqual(room["mode"], "mention")
        self.assertEqual(room["daily_cap_usd"], "0.500000")
        self.assertEqual(room["cost"]["month_cap_usd"], "25.000000")
        self.assertEqual(room["cost"]["room_day_remaining_usd"], "0.500000")
        rid = room["id"]
        status, created = self.req("POST", f"/api/v1/rooms/{rid}/messages", {
            "text": "@Claude hello", "idempotency_key": "android-msg-1",
        }, headers=self.auth())
        self.assertEqual(status, 201)
        self.hub.pump_until_idle()
        status, replay = self.req("POST", f"/api/v1/rooms/{rid}/messages", {
            "text": "@Claude hello",
        }, headers=self.auth({"Idempotency-Key": "android-msg-1"}))
        self.assertEqual(status, 200)
        self.assertTrue(replay["replay"])
        self.assertEqual(replay["message"]["id"], created["message"]["id"])
        status, page = self.req("GET", f"/api/v1/rooms/{rid}/messages?after=0", headers=self.auth())
        self.assertEqual(status, 200)
        speakers = [m["speaker"] for m in page["messages"]]
        self.assertEqual(speakers[0], "john")
        self.assertIn("claude", speakers)
        cursor = created["message"]["id"]
        status, later = self.req("GET", f"/api/v1/rooms/{rid}/messages?after={cursor}", headers=self.auth())
        self.assertTrue(all(m["id"] > cursor for m in later["messages"]))
        self.assertTrue(any(m["speaker"] == "claude" for m in later["messages"]))
        status, cost = self.req("GET", f"/api/v1/rooms/{rid}/cost", headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(cost["timezone"], "America/New_York")
        self.assertGreater(cost["month_charged_usd"], "0.000000")
        self.assertIn("room_day_charged_usd", cost)
        # Reserved before the provider call, then released down to reported usage.
        self.assertGreater(held["open"], 0)
        self.assertEqual(cost["month_open_usd"], "0.000000")
        settled = int(cost["month_settled_usd"].replace(".", ""))
        self.assertLess(settled, held["open"])
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.adapter.calls[0].max_output_tokens, 600)

        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", f"/api/v1/rooms/{rid}/stream?after=0", headers=self.auth())
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("text/event-stream"))
        blob = b""
        while b"\n\n" not in blob:
            chunk = resp.read(1)
            if not chunk:
                break
            blob += chunk
        conn.close()
        self.assertIn(b"event: message", blob)
        self.assertIn(b"@Claude hello", blob)

    def test_cap_pauses_the_room_with_one_system_message(self):
        # $1 per output token, reply cap clamped by this hub's settings via a dedicated hub.
        self.hub.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()
        bots = [bot("claude", "Claude", model="pricey")]
        cfg = make_settings(
            Path(self.tmp.name), bots,
            {"pricey": {"in": "0", "out": "1000000"}},  # $1 per token
            monthly_cap_usd="25.00",
            room_daily_cap_usd="0.50",
            reply_max_tokens=1,
        )
        adapter = FakeAdapter(text="should not be called", usage=(0, 1))
        hub = Hub(cfg, keys_for(cfg), {"claude": adapter}, clock=self.clock, autostart=False, gate_secret=GATE)
        self.hub = hub
        self.httpd = bind(hub, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]
        # One output token at $1 is already over the $0.50 daily cap, so the call is refused.
        _status, room = self.req("POST", "/api/v1/rooms", {
            "name": "Plan", "goal": "Stay cheap.", "members": ["claude"], "daily_cap_usd": "0.50",
        }, headers=self.auth())
        rid = room["id"]
        status, _created = self.req("POST", f"/api/v1/rooms/{rid}/messages", {
            "text": "@Claude go",
        }, headers=self.auth())
        self.assertEqual(status, 201)
        hub.pump_until_idle()
        self.assertEqual(adapter.calls, [])
        _status, page = self.req("GET", f"/api/v1/rooms/{rid}/messages?after=0", headers=self.auth())
        texts = [m["text"] for m in page["messages"]]
        self.assertEqual(texts.count(cap_text("daily", 500_000)), 1)
        _status, room = self.req("GET", f"/api/v1/rooms/{rid}", headers=self.auth())
        self.assertEqual(room["status"], "paused")
        self.assertEqual(room["pause_reason"], "cap_daily")
        # A second human message does not add a second system line.
        self.req("POST", f"/api/v1/rooms/{rid}/messages", {"text": "@Claude again"}, headers=self.auth())
        hub.pump_until_idle()
        _status, page = self.req("GET", f"/api/v1/rooms/{rid}/messages?after=0", headers=self.auth())
        texts = [m["text"] for m in page["messages"]]
        self.assertEqual(texts.count(cap_text("daily", 500_000)), 1)
        self.assertEqual(adapter.calls, [])

    def test_reconcile_releases_a_hold(self):
        held = self.hub.ledger.reserve(
            room_id="room_aabbccddeeff0011", bot_id="claude", model="m", month="2026-12", day="2026-12-12",
            amount=400, input_tokens=10, output_cap=10, in_per_million=1_000_000, out_per_million=1_000_000,
            room_daily_cap=10_000, now_iso="2026-12-12T16:00:00+00:00",
        )
        status, body = self.req(
            "POST", f"/api/v1/reservations/{held.reservation_id}/reconcile",
            {"input_tokens": 5, "output_tokens": 5}, headers=self.auth(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "settled")
        self.assertEqual(body["reserved_usd"], "0.000400")
        self.assertEqual(body["settled_usd"], "0.000010")
        status, missing = self.req(
            "POST", "/api/v1/reservations/999/reconcile", {}, headers=self.auth(),
        )
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
