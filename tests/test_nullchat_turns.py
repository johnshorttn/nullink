"""Turn guards: mentions, chain limits, stop/pause, repeat, rate, unknown model."""
from __future__ import annotations

import tempfile
import unittest
from datetime import timedelta, timezone
from pathlib import Path

from nullchat_hub.db import iso
from nullchat_hub.hub import Hub
from nullchat_hub.db import Clock
from tests.nullchat_support import FakeAdapter, adapter_map, bot, keys_for, make_settings

ROOT = Path(__file__).resolve().parents[1]


class TurnTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        self.clock = Clock(__import__("datetime").datetime(2026, 12, 12, 18, 0, tzinfo=timezone.utc))

    def tearDown(self):
        if getattr(self, "hub", None):
            self.hub.shutdown()
        self.tmp.cleanup()

    def _hub(self, bots, prices=None, adapters=None, **overrides):
        prices = prices or {b.get("model") or "unused": {"in": "0", "out": "1"} for b in bots if b.get("model")}
        if not prices:
            prices = {"unused": {"in": "0", "out": "1"}}
        cfg = make_settings(self.path, bots, prices, **overrides)
        keys = keys_for(cfg)
        mapping = adapters or adapter_map(cfg)
        self.hub = Hub(cfg, keys, mapping, clock=self.clock, autostart=False, gate_secret="test-gate-secret")
        self.cfg = cfg
        self.adapters = mapping
        return self.hub

    def _room(self, members, daily="25.00"):
        return self.hub.create_room({
            "name": "Plan",
            "goal": "Ship the hub without blowing the cap.",
            "members": members,
            "daily_cap_usd": daily,
        })

    def _reasons(self):
        return self.hub.store.read(lambda conn: [
            dict(row) for row in conn.execute(
                "SELECT bot_id, status, skip_reason, cause FROM turns ORDER BY id"
            )
        ])

    def test_chain_opens_only_on_a_human_mention(self):
        claude = FakeAdapter(text="@ChatGPT your thoughts")
        chatgpt = FakeAdapter(text="noted, no further mention")
        hub = self._hub([
            bot("claude", "Claude", model="m"),
            bot("chatgpt", "ChatGPT", provider="openai", model="m"),
        ], prices={"m": {"in": "0", "out": "1"}}, adapters={
            "claude": claude, "chatgpt": chatgpt,
        })
        room = self._room(["claude", "chatgpt"])
        code, body = hub.post_message(room["id"], {"text": "hello with no mention"})
        self.assertEqual(code, 201)
        hub.pump_until_idle()
        self.assertEqual(claude.calls, [])
        chains = hub.store.read(lambda c: c.execute("SELECT COUNT(*) AS n FROM chains").fetchone()["n"])
        self.assertEqual(chains, 0)
        hub.post_message(room["id"], {"text": "@Claude take a look"})
        hub.pump_until_idle()
        self.assertEqual(len(claude.calls), 1)
        self.assertEqual(len(chatgpt.calls), 1)
        chains = hub.store.read(lambda c: [dict(r) for r in c.execute("SELECT * FROM chains")])
        self.assertEqual(len(chains), 1)
        human = hub.store.read(lambda c: dict(c.execute(
            "SELECT * FROM messages WHERE id=?", (chains[0]["human_message_id"],)
        ).fetchone()))
        self.assertEqual(human["speaker_kind"], "human")
        # The bot-to-bot reply did not open a second chain.
        self.assertEqual(len(chains), 1)

    def test_everyone_mention_and_email_is_not_a_mention(self):
        adapters = {}
        bots = []
        for bot_id, name, provider in (
            ("claude", "Claude", "anthropic"),
            ("chatgpt", "ChatGPT", "openai"),
            ("grok", "Grok", "xai"),
            ("deepseek", "DeepSeek", "deepseek"),
        ):
            bots.append(bot(bot_id, name, provider=provider, model="m"))
            adapters[bot_id] = FakeAdapter(text="distinct " + bot_id)
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters=adapters)
        room = self._room([b["id"] for b in bots])
        hub.post_message(room["id"], {"text": "mail me at john@claude.com"})
        hub.pump_until_idle()
        self.assertEqual(adapters["claude"].calls, [])
        hub.post_message(room["id"], {"text": "@everyone look at this"})
        hub.pump_until_idle()
        self.assertEqual(sorted(name for name, ad in adapters.items() if ad.calls), 
                         ["chatgpt", "claude", "deepseek", "grok"])

    def test_max_six_bot_turns_and_three_bot_to_bot(self):
        bots = [bot(f"b{i}", f"Bot{i}", model="m") for i in range(7)]
        words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"]
        adapters = {b["id"]: FakeAdapter(text=words[i]) for i, b in enumerate(bots)}
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters=adapters)
        room = self._room([b["id"] for b in bots])
        hub.post_message(room["id"], {"text": "@everyone go"})
        hub.pump_until_idle()
        called = [b["id"] for b in bots if adapters[b["id"]].calls]
        self.assertEqual(len(called), 6)
        self.assertEqual(adapters["b6"].calls, [])

        # A fresh room: one human mention, then each reply mentions the next. Stop after 3 bot-to-bot.
        order = ["claude", "chatgpt", "grok", "deepseek"]
        nxt = {"claude": "@ChatGPT go", "chatgpt": "@Grok go", "grok": "@Deepseek go", "deepseek": "@Claude again"}
        bots2 = [
            bot("claude", "Claude", model="m"),
            bot("chatgpt", "ChatGPT", provider="openai", model="m"),
            bot("grok", "Grok", provider="xai", model="m"),
            bot("deepseek", "DeepSeek", provider="deepseek", model="m"),
        ]
        adapters2 = {b["id"]: FakeAdapter(text=nxt[b["id"]]) for b in bots2}
        hub.shutdown()
        hub = self._hub(bots2, prices={"m": {"in": "0", "out": "1"}}, adapters=adapters2)
        room = self._room([b["id"] for b in bots2])
        hub.post_message(room["id"], {"text": "@Claude start"})
        hub.pump_until_idle()
        self.assertEqual([len(adapters2[i].calls) for i in order], [1, 1, 1, 1])
        # Claude was not called again: that would be a 4th bot-to-bot turn.
        chain = hub.store.read(lambda c: dict(c.execute(
            "SELECT * FROM chains WHERE room_id=?", (room["id"],)
        ).fetchone()))
        self.assertEqual(chain["status"], "closed")
        self.assertEqual(chain["close_reason"], "max_bot_to_bot")
        self.assertEqual(chain["bot_turns"], 4)
        self.assertEqual(chain["consecutive_b2b"], 3)

    def test_repeat_detector_stops_the_chain(self):
        bots = [bot(i, n, provider=p, model="m") for i, n, p in (
            ("claude", "Claude", "anthropic"),
            ("chatgpt", "ChatGPT", "openai"),
            ("grok", "Grok", "xai"),
            ("deepseek", "DeepSeek", "deepseek"),
        )]
        text = "Sure, I can help with that."
        adapters = {b["id"]: FakeAdapter(text=text) for b in bots}
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters=adapters)
        room = self._room([b["id"] for b in bots])
        hub.post_message(room["id"], {"text": "@everyone weigh in"})
        hub.pump_until_idle()
        called = sum(len(a.calls) for a in adapters.values())
        self.assertEqual(called, 3)
        self.assertEqual(adapters["deepseek"].calls, [])
        chain = hub.store.read(lambda c: dict(c.execute("SELECT * FROM chains").fetchone()))
        self.assertEqual(chain["close_reason"], "repeat")
        notices = [m for m in hub.list_messages(room["id"], 0, 50)["messages"] if m["speaker"] == "system"]
        self.assertEqual(len(notices), 1)
        self.assertIn("nearly the same", notices[0]["text"])
        # The stop closes that chain only: a later human message starts with an empty repeat window.
        hub.post_message(room["id"], {"text": "@Claude one more time"})
        hub.pump_until_idle()
        self.assertEqual(len(adapters["claude"].calls), 2)
        self.assertEqual(hub.get_room(room["id"])["status"], "active")

    def test_chain_time_limit_blocks_the_call_and_a_late_reply_cannot_restart(self):
        claude = FakeAdapter(text="@ChatGPT continue")
        chatgpt = FakeAdapter(text="too late")
        hub = self._hub([
            bot("claude", "Claude", model="m"),
            bot("chatgpt", "ChatGPT", provider="openai", model="m"),
        ], prices={"m": {"in": "0", "out": "1"}}, adapters={"claude": claude, "chatgpt": chatgpt})
        room = self._room(["claude", "chatgpt"])
        hub.post_message(room["id"], {"text": "@Claude now"})
        self.clock.set(self.clock.now() + timedelta(minutes=31))
        hub.pump_until_idle()
        self.assertEqual(claude.calls, [])
        self.assertEqual(self._reasons()[0]["skip_reason"], "time_limit")

        hub.shutdown()
        self.clock.set(__import__("datetime").datetime(2026, 12, 12, 18, 0, tzinfo=timezone.utc))

        def push_clock(_ctx):
            self.clock.set(self.clock.now() + timedelta(minutes=31))

        claude = FakeAdapter(text="@ChatGPT continue", on_send=push_clock)
        chatgpt = FakeAdapter(text="should not run")
        hub = self._hub([
            bot("claude", "Claude", model="m"),
            bot("chatgpt", "ChatGPT", provider="openai", model="m"),
        ], prices={"m": {"in": "0", "out": "1"}}, adapters={"claude": claude, "chatgpt": chatgpt})
        room = self._room(["claude", "chatgpt"])
        hub.post_message(room["id"], {"text": "@Claude now"})
        hub.pump_until_idle()
        self.assertEqual(len(claude.calls), 1)
        self.assertEqual(chatgpt.calls, [])
        stored = hub.list_messages(room["id"], 0, 20)
        self.assertTrue(any(m["speaker"] == "claude" for m in stored["messages"]))

    def test_rate_limits_for_api_and_slack_agents(self):
        claude = FakeAdapter(text="ok")
        hub = self._hub(
            [bot("claude", "Claude", model="m")],
            prices={"m": {"in": "0", "out": "1"}},
            adapters={"claude": claude},
            api_turns_per_hour=2,
        )
        room = self._room(["claude"])
        for _ in range(3):
            hub.post_message(room["id"], {"text": "@Claude go"})
            hub.pump_until_idle()
        self.assertEqual(len(claude.calls), 2)
        self.assertEqual(self._reasons()[-1]["skip_reason"], "rate_limit")
        self.clock.set(self.clock.now() + timedelta(hours=1, minutes=1))
        hub.post_message(room["id"], {"text": "@Claude again"})
        hub.pump_until_idle()
        self.assertEqual(len(claude.calls), 3)

        morc_calls = []

        class Boom:
            def payload(self, ctx):
                return {}
            def payload_json(self, ctx):
                return "{}"
            def send(self, ctx):
                morc_calls.append(ctx)
                raise AssertionError("slack stub must not be called")

        hub.shutdown()
        hub = self._hub(
            [bot("morc", "Morc", kind="slack"), bot("claude", "Claude", model="m")],
            prices={"m": {"in": "0", "out": "1"}},
            adapters={"morc": Boom(), "claude": FakeAdapter()},
        )
        room = self._room(["morc"])
        stamp = iso(self.clock.now())

        def seed(conn):
            for _ in range(3):
                conn.execute(
                    """
                    INSERT INTO turns (chain_id, room_id, bot_id, cause, status, created_at, started_at, finished_at)
                    VALUES ('chain_seed', ?, 'morc', 'human', 'done', ?, ?, ?)
                    """,
                    (room["id"], stamp, stamp, stamp),
                )
        hub.store.transaction(seed)
        hub.post_message(room["id"], {"text": "@Morc status"})
        hub.pump_until_idle()
        self.assertEqual(morc_calls, [])
        self.assertEqual(self._reasons()[-1]["skip_reason"], "rate_limit")

    def test_unknown_model_is_refused_and_a_priced_model_is_not(self):
        called = FakeAdapter()
        hub = self._hub(
            [bot("claude", "Claude", model="no-such-model"), bot("chatgpt", "ChatGPT", provider="openai", model="known")],
            prices={"known": {"in": "0", "out": "1"}},
            adapters={"claude": called, "chatgpt": FakeAdapter(text="hi")},
        )
        room = self._room(["claude", "chatgpt"])
        hub.post_message(room["id"], {"text": "@Claude @ChatGPT hi"})
        hub.pump_until_idle()
        self.assertEqual(called.calls, [])
        reasons = {row["bot_id"]: row["skip_reason"] for row in self._reasons()}
        self.assertEqual(reasons["claude"], "unknown_model")
        claude_rows = hub.store.read(lambda c: c.execute(
            "SELECT COUNT(*) AS n FROM reservations WHERE bot_id='claude'"
        ).fetchone()["n"])
        self.assertEqual(claude_rows, 0)
        # chatgpt was priced, so it did spend a settled row rather than being refused as unknown.
        self.assertEqual(reasons.get("chatgpt"), None)
        self.assertEqual(len(hub.adapters["chatgpt"].calls), 1)

    def test_missing_key_does_not_reserve(self):
        hub = self._hub([bot("claude", "Claude", model="m")], prices={"m": {"in": "1", "out": "1"}})
        hub.keys = keys_for(hub.settings, value=None)
        room = self._room(["claude"])
        hub.post_message(room["id"], {"text": "@Claude hi"})
        hub.pump_until_idle()
        self.assertEqual(self._reasons()[0]["skip_reason"], "missing_key")
        self.assertEqual(hub.ledger.snapshot(month="2026-12")["month_charged_micros"], 0)

    def test_reply_cap_is_600_and_context_names_the_room(self):
        seen = FakeAdapter(text="ok")
        hub = self._hub(
            [bot("claude", "Claude", model="m", persona="Careful and direct.")],
            prices={"m": {"in": "0", "out": "1"}},
            adapters={"claude": seen},
            reply_max_tokens=900,  # clamped
        )
        self.assertEqual(hub.settings.reply_max_tokens, 600)
        room = self._room(["claude", ] if False else ["claude"])
        # add a second member via update so the member list is in the prompt
        hub.update_room(room["id"], {"members": ["claude"]})
        hub.post_message(room["id"], {"text": "@Claude hello"})
        hub.pump_until_idle()
        ctx = seen.calls[0]
        self.assertEqual(ctx.max_output_tokens, 600)
        self.assertIn("Careful and direct.", ctx.system)
        self.assertIn("Ship the hub without blowing the cap.", ctx.system)
        self.assertIn("Claude (claude)", ctx.system)
        self.assertIn("Keep this reply within 600 tokens.", ctx.system)
        self.assertIn("John: @Claude hello", ctx.transcript)

    def test_stop_and_pause_survive_restart(self):
        adapter = FakeAdapter()
        bots = [bot("claude", "Claude", model="m")]
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters={"claude": adapter})
        room = self._room(["claude"])
        paused = hub.set_control(room["id"], "paused")
        self.assertEqual(paused["status"], "paused")
        hub.shutdown()
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters={"claude": adapter})
        self.assertEqual(hub.get_room(room["id"])["status"], "paused")
        hub.post_message(room["id"], {"text": "@Claude are you there"})
        hub.pump_until_idle()
        self.assertEqual(adapter.calls, [])
        hub.set_control(room["id"], "stopped")
        hub.shutdown()
        hub = self._hub(bots, prices={"m": {"in": "0", "out": "1"}}, adapters={"claude": adapter})
        self.assertEqual(hub.get_room(room["id"])["status"], "stopped")
        hub.post_message(room["id"], {"text": "@Claude still there"})
        hub.pump_until_idle()
        self.assertEqual(adapter.calls, [])
        hub.set_control(room["id"], "active")
        hub.post_message(room["id"], {"text": "@Claude now"})
        hub.pump_until_idle()
        self.assertEqual(len(adapter.calls), 1)

    def test_idempotency_key_does_not_double_spend(self):
        adapter = FakeAdapter(text="once")
        hub = self._hub(
            [bot("claude", "Claude", model="m")],
            prices={"m": {"in": "0", "out": "1"}},
            adapters={"claude": adapter},
        )
        room = self._room(["claude"])
        key = "client-key-001"
        code1, first = hub.post_message(room["id"], {"text": "@Claude once", "idempotency_key": key})
        code2, second = hub.post_message(room["id"], {"text": "@Claude once", "idempotency_key": key})
        self.assertEqual((code1, code2), (201, 200))
        self.assertTrue(second["replay"])
        self.assertEqual(first["message"]["id"], second["message"]["id"])
        with self.assertRaises(Exception) as caught:
            hub.post_message(room["id"], {"text": "@Claude different", "idempotency_key": key})
        self.assertEqual(caught.exception.status, 409)
        hub.pump_until_idle()
        self.assertEqual(len(adapter.calls), 1)

    def test_slack_stub_is_not_called_and_does_not_reserve(self):
        hub = self._hub(
            [bot("morc", "Morc", kind="slack"), bot("claude", "Claude", model="m")],
            prices={"m": {"in": "1", "out": "1"}},
        )
        room = self._room(["morc", "claude"])
        hub.post_message(room["id"], {"text": "@Morc hello"})
        hub.pump_until_idle()
        self.assertEqual(self._reasons()[0]["skip_reason"], "missing_slack_channel")
        self.assertEqual(hub.ledger.snapshot(month="2026-12")["month_charged_micros"], 0)

    def test_example_roster_and_guard_ceilings(self):
        from nullchat_hub.config import load
        cfg = load(ROOT / "nullchat_hub" / "deploy" / "hub.example.json")
        self.assertEqual([b.id for b in cfg.bots], ["claude", "chatgpt", "grok", "deepseek", "morc", "opie", "forge"])
        self.assertEqual(cfg.monthly_cap_micros, 25_000_000)
        self.assertEqual(cfg.room_daily_cap_micros, 500_000)
        self.assertEqual(cfg.max_bot_turns, 6)
        self.assertEqual(cfg.max_consecutive_b2b, 3)
        self.assertEqual(cfg.reply_max_tokens, 600)
        self.assertEqual(cfg.chain_limit_seconds, 1800)
        self.assertEqual(cfg.bot("claude").turns_per_hour, 10)
        self.assertEqual(cfg.bot("morc").kind, "slack")
        self.assertEqual(cfg.bot("morc").turns_per_hour, 3)
        self.assertEqual(cfg.bot("forge").turns_per_hour, 3)
        self.assertIsNotNone(cfg.price_for("claude-sonnet-4-5"))
        self.assertIsNone(cfg.price_for("not-a-model"))
        text = (ROOT / "nullchat_hub" / "deploy" / "nullchat-hub.service").read_text(encoding="utf-8")
        self.assertIn("NOT INSTALLED", text)
        self.assertIn("ProtectSystem=strict", text)
        self.assertIn("nullchat_hub", text)


if __name__ == "__main__":
    unittest.main()
