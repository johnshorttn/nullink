"""Council relay: loop guards, spend caps, /stop, and mocked providers."""
from __future__ import annotations

import io
import json
import os
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import server

from council_relay.adapters.anthropic import AnthropicAdapter
from council_relay.adapters.base import Reply
from council_relay.adapters.codex import argv, parse_exec_output
from council_relay.adapters.cursor import CursorAdapter
from council_relay.adapters.gemini import GeminiAdapter
from council_relay.adapters.openai_compat import OpenAICompatAdapter
from council_relay.config import from_dict, load
from council_relay.context import estimate_tokens, trim
from council_relay.http_json import ProviderError, request_json
from council_relay.policy import RoomMessage, pair_blocked
from council_relay.poster import PostError, Poster
from council_relay.relay import Relay
from council_relay.secrets import redact
from council_relay.watch import serve
from council_relay.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "deploy" / "council-relay.config.example.json"
CLOCK = datetime(2026, 12, 9, 15, tzinfo=timezone.utc).timestamp()
DAY = "2026-12-09"
MONTH = "2026-12"


class Fake:
    kind = "sync"

    def __init__(self, texts=None):
        self.texts = list(texts or [])
        self.calls = []

    def complete(self, system, transcript, participant):
        self.calls.append((participant.id, system, transcript))
        text = self.texts.pop(0) if self.texts else f"from-{participant.id}"
        return Reply(
            text=text, prompt_tokens=10, completion_tokens=5,
            model="fake", provider=participant.provider,
        )


class MemoryPoster:
    def __init__(self):
        self.posts = []
        self.ids = 10000

    def post(self, agent, text):
        self.ids += 1
        msg = {
            "id": self.ids, "role": "agent",
            "text": f"[{agent}] {text}", "session_id": "council",
        }
        self.posts.append(msg)
        return msg


class JSONResp:
    def __init__(self, payload, status=200):
        self._body = json.dumps(payload).encode()
        self.status = status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _seat(pid, name, provider, env):
    return {
        "id": pid, "name": name, "provider": provider, "enabled": True,
        "persona": f"{name} persona", "model": "fake-model",
        "key_env": env, "max_output_tokens": 50,
    }


class RelayCase(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.poster = MemoryPoster()
        self.fakes = {}
        self.n = 0
        self._env = {
            "COUNCIL_TEST_ANTHROPIC": "council-test-key-anthropic-aaa",
            "COUNCIL_TEST_OPENAI": "council-test-key-openai-bbb",
            "COUNCIL_TEST_CURSOR": "council-test-key-cursor-ccc",
        }
        for key, value in self._env.items():
            os.environ[key] = value
        self.addCleanup(self._clear_env)

    def _clear_env(self):
        for key in self._env:
            os.environ.pop(key, None)

    def user(self, text):
        self.n += 1
        return RoomMessage(self.n, "user", text, "council")

    def bot(self, name, text):
        self.n += 1
        return RoomMessage(self.n, "agent", f"[{name}] {text}", "council")

    def make(self, mode="mentions", seats=None, fakes=None, **overrides):
        seats = seats or [
            _seat("claude", "Claude", "anthropic", "COUNCIL_TEST_ANTHROPIC"),
            _seat("jinx", "Jinx", "openai", "COUNCIL_TEST_OPENAI"),
        ]
        raw = {
            "enabled": True, "mode": mode, "moderator": "claude",
            "max_turns": 4, "loop_pair_limit": 4,
            "room_daily_usd": 0.50, "provider_daily_usd": 0.50, "monthly_usd": 25,
            "rate_limit": 6, "rate_window_sec": 60,
            "participants": seats,
        }
        raw.update(overrides)
        cfg = from_dict(raw)
        adapters = {}
        for seat in cfg.participants:
            adapters[seat.id] = (fakes or {}).get(seat.id) or Fake()
        self.fakes = adapters
        relay = Relay(
            cfg, adapters, self.poster,
            self.root / "audit.jsonl", self.root / "state.json",
            clock=lambda: CLOCK,
        )
        relay.spend.day = DAY
        relay.spend.month = MONTH
        self.relay = relay
        return relay

    def audits(self):
        path = self.root / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def feed_last(self):
        post = self.poster.posts[-1]
        self.relay.handle(RoomMessage(post["id"], post["role"], post["text"], "council"))

    def test_council_stays_unwoken(self):
        self.assertIn("council", server.BRIDGE_SESSIONS)

    def test_mentions_route_only_the_named_seat(self):
        relay = self.make()
        relay.handle(self.user("hello"))
        self.assertEqual(self.fakes["claude"].calls, [])
        relay.handle(self.user("@Claude zebra-token"))
        self.assertEqual([c[0] for c in self.fakes["claude"].calls], ["claude"])
        self.assertEqual(self.fakes["jinx"].calls, [])
        self.assertIn("Claude persona", self.fakes["claude"].calls[0][1])
        self.assertIn("[Claude]", self.poster.posts[-1]["text"])
        blob = (self.root / "audit.jsonl").read_text()
        self.assertNotIn("council-test-key", blob)
        self.assertNotIn("zebra-token", blob)
        call = [row for row in self.audits() if row.get("event") == "call"][-1]
        self.assertEqual(call["provider"], "anthropic")
        self.assertEqual(call["prompt_tokens"], 10)
        self.assertGreater(call["cost_usd"], 0)

    def test_all_respects_max_turns_and_seat_order(self):
        relay = self.make(max_turns=1)
        relay.handle(self.user("@all thoughts"))
        self.assertEqual(len(self.fakes["claude"].calls), 1)
        self.assertEqual(self.fakes["jinx"].calls, [])

    def test_self_mention_does_not_answer(self):
        relay = self.make()
        claude = Fake(texts=["ask @Claude again"])
        relay.adapters["claude"] = claude
        self.fakes["claude"] = claude
        relay.handle(self.user("@Claude go"))
        self.feed_last()
        self.assertEqual(len(claude.calls), 1)

    def test_round_robin_stops_at_max_turns(self):
        relay = self.make(mode="round_robin", max_turns=2)
        relay.handle(self.user("hello"))
        self.feed_last()
        self.feed_last()
        called = [c[0] for c in self.fakes["claude"].calls + self.fakes["jinx"].calls]
        self.assertEqual(called, ["claude", "jinx"])

    def test_pair_guard_stops_a_two_seat_loop(self):
        relay = self.make(mode="round_robin", max_turns=10, loop_pair_limit=4)
        relay.handle(self.user("go"))
        for _ in range(6):
            if not self.poster.posts:
                break
            before = len(self.poster.posts)
            self.feed_last()
            if len(self.poster.posts) == before:
                break
        posts = [p["text"].split("]", 1)[0][1:] for p in self.poster.posts]
        self.assertEqual(posts, ["Claude", "Jinx", "Claude", "Jinx"])
        self.assertTrue(pair_blocked(["claude", "jinx", "claude", "jinx"], 4))
        self.assertFalse(pair_blocked(["claude", "jinx", "claude"], 4))

    def test_moderator_hands_off_on_mention(self):
        claude = Fake(texts=["see @Jinx", "done"])
        jinx = Fake(texts=["ok"])
        relay = self.make(mode="moderator", max_turns=3, fakes={"claude": claude, "jinx": jinx})
        relay.handle(self.user("hello"))
        self.feed_last()
        self.feed_last()
        self.feed_last()
        self.assertEqual([c[0] for c in claude.calls], ["claude", "claude"])
        self.assertEqual(len(jinx.calls), 1)

    def test_stop_and_resume_are_human_only(self):
        relay = self.make()
        relay.handle(self.bot("Claude", "/stop"))
        self.assertFalse(relay.spend.halted)
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(len(self.fakes["claude"].calls), 1)
        relay.handle(self.user("/stop now"))
        self.assertTrue(relay.spend.halted)
        self.assertTrue(any(p["text"].startswith("[Council]") for p in self.poster.posts))
        relay.handle(self.user("@Claude again"))
        self.assertEqual(len(self.fakes["claude"].calls), 1)
        relay.handle(self.user("/resume"))
        self.assertFalse(relay.spend.halted)
        relay.handle(self.user("@Jinx go"))
        self.assertEqual(len(self.fakes["jinx"].calls), 1)

    def test_room_daily_cap_blocks_before_the_call(self):
        relay = self.make()
        relay.spend.room_day_usd = 0.50
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(self.fakes["claude"].calls, [])
        self.assertTrue(any(row.get("reason") == "cap_room_daily" for row in self.audits()))

    def test_provider_cap_leaves_the_other_seat(self):
        relay = self.make()
        relay.spend.provider_day_usd["anthropic"] = 0.50
        relay.handle(self.user("@all hi"))
        self.assertEqual(self.fakes["claude"].calls, [])
        self.assertEqual(len(self.fakes["jinx"].calls), 1)
        self.assertTrue(any(row.get("reason") == "cap_provider_daily" for row in self.audits()))

    def test_monthly_cap_blocks(self):
        relay = self.make()
        relay.spend.month_usd = 25
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(self.fakes["claude"].calls, [])
        self.assertTrue(any(row.get("reason") == "cap_monthly" for row in self.audits()))

    def test_rate_limit(self):
        relay = self.make(rate_limit=1)
        relay.handle(self.user("@Claude @Jinx both"))
        self.assertEqual(len(self.fakes["claude"].calls), 1)
        self.assertEqual(self.fakes["jinx"].calls, [])
        self.assertTrue(any(row.get("reason") == "rate" for row in self.audits()))

    def test_missing_key_skips(self):
        os.environ.pop("COUNCIL_TEST_ANTHROPIC", None)
        relay = self.make()
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(self.fakes["claude"].calls, [])
        self.assertTrue(any(row.get("reason") == "no_key" for row in self.audits()))

    def test_context_is_trimmed_to_the_budget(self):
        relay = self.make(context_token_budget=40, context_messages=10)
        relay.handle(self.user("x" * 800))
        relay.handle(self.user("@Claude please answer"))
        transcript = self.fakes["claude"].calls[0][2]
        self.assertIn("please answer", transcript)
        self.assertNotIn("x" * 80, transcript)
        self.assertLessEqual(estimate_tokens(transcript), 40)
        packed = trim(["[John] " + ("y" * 400), "[John] tail"], 20, "[John] tail")
        self.assertIn("tail", packed)
        self.assertNotIn("y" * 50, packed)

    def test_bootstrap_does_not_replay_history(self):
        relay = self.make()
        path = self.root / "messages.jsonl"
        old = {"role": "user", "text": "@Claude old", "session_id": "council"}
        path.write_text(json.dumps(old) + "\n", encoding="utf-8")
        self.assertEqual(relay.drain(path), 0)
        self.assertEqual(self.fakes["claude"].calls, [])
        new = {"role": "user", "text": "@Claude new", "session_id": "council"}
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(new) + "\n")
        self.assertEqual(relay.drain(path), 1)
        self.assertEqual(len(self.fakes["claude"].calls), 1)
        self.assertIn("new", self.fakes["claude"].calls[0][2])

    def test_disabled_relay_does_not_call(self):
        relay = self.make(enabled=False)
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(self.fakes["claude"].calls, [])

    def test_audit_scrubs_a_key_that_leaks_into_an_error(self):
        relay = self.make()
        key = os.environ["COUNCIL_TEST_ANTHROPIC"]

        class Leak(Fake):
            def complete(self, system, transcript, participant):
                raise RuntimeError(f"provider blew up {key}")

        relay.adapters["claude"] = Leak()
        relay.handle(self.user("@Claude hi"))
        blob = (self.root / "audit.jsonl").read_text()
        self.assertNotIn(key, blob)
        self.assertIn("[redacted]", blob)
        self.assertIn("[redacted]", redact(f"see {key} tail", [key]))

    def test_poll_floor_and_example_config(self):
        cfg = from_dict({"poll_seconds": 1, "participants": []})
        self.assertEqual(cfg.poll_seconds, 15.0)
        example = load(EXAMPLE)
        self.assertFalse(example.enabled)
        self.assertEqual(example.mode, "mentions")
        self.assertEqual(example.room_daily_usd, 0.50)
        self.assertEqual(example.monthly_usd, 25)
        providers = [p.provider for p in example.participants]
        self.assertEqual(providers, [
            "anthropic", "openai", "xai", "deepseek", "gemini", "local", "codex", "cursor",
        ])
        self.assertTrue(all(not p.enabled for p in example.participants))
        text = EXAMPLE.read_text() + (ROOT / "deploy" / "council-relay.env.example").read_text()
        self.assertNotIn("sk-", text)
        unit = (ROOT / "deploy" / "nullink-council-relay.service").read_text()
        self.assertIn("User=nullink-council", unit)
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertNotIn("User=root", unit)

    def test_check_does_not_print_the_key(self):
        cfg_path = self.root / "config.json"
        raw = {
            "enabled": True,
            "participants": [_seat("claude", "Claude", "anthropic", "COUNCIL_TEST_ANTHROPIC")],
        }
        cfg_path.write_text(json.dumps(raw), encoding="utf-8")
        buf = io.StringIO()
        from contextlib import redirect_stdout
        with redirect_stdout(buf):
            code = main(["--config", str(cfg_path), "--check"])
        self.assertEqual(code, 0)
        self.assertIn("key=present", buf.getvalue())
        self.assertNotIn(self._env["COUNCIL_TEST_ANTHROPIC"], buf.getvalue())


class AdapterCase(unittest.TestCase):
    def test_poster_is_loopback_only_and_sends_no_proxy_headers(self):
        self.assertRaises(PostError, Poster, "https://example.com/api")
        self.assertRaises(PostError, Poster, "http://8.8.8.8:8766")
        self.assertRaises(PostError, Poster, "http://user:pw@127.0.0.1:8766")
        seen = []

        def opener(req, timeout=None):
            seen.append(req)
            return JSONResp({"ok": True, "message": {"id": 7, "text": "[Claude] hi"}})

        msg = Poster("http://127.0.0.1:8766", opener=opener).post("Claude", "hi")
        self.assertEqual(msg["id"], 7)
        names = {key.lower() for key, _value in seen[0].header_items()}
        self.assertFalse(any(name.startswith("x-forwarded") for name in names))

    def test_http_error_redacts_the_key(self):
        key = "sk-ant-supersecretvalue123456"

        def opener(req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 401, "no", hdrs=None, fp=io.BytesIO(f"bad {key}".encode()),
            )

        with self.assertRaises(ProviderError) as caught:
            request_json("POST", "https://api.example/v1", {"a": 1},
                         {"x-api-key": key}, 5, opener=opener)
        self.assertNotIn(key, str(caught.exception))
        self.assertIn("[redacted]", str(caught.exception))

    def test_chat_adapters_parse_usage_and_keep_the_key_out_of_the_url(self):
        os.environ["COUNCIL_TEST_ANTHROPIC"] = "council-test-key-anthropic-aaa"
        os.environ["COUNCIL_TEST_OPENAI"] = "council-test-key-openai-bbb"
        os.environ["COUNCIL_TEST_GEMINI"] = "council-test-key-gemini-ddd"
        self.addCleanup(os.environ.pop, "COUNCIL_TEST_ANTHROPIC", None)
        self.addCleanup(os.environ.pop, "COUNCIL_TEST_OPENAI", None)
        self.addCleanup(os.environ.pop, "COUNCIL_TEST_GEMINI", None)
        seen = []

        def opener(req, timeout=None):
            seen.append(req)
            url = req.full_url
            if "anthropic" in url:
                payload = {"model": "claude-haiku-4-5", "content": [{"type": "text", "text": "from-claude"}],
                           "usage": {"input_tokens": 3, "output_tokens": 2}}
            elif "generativelanguage" in url:
                self.assertNotIn("council-test-key", url)
                payload = {"candidates": [{"content": {"parts": [{"text": "from-gemini"}]}}],
                           "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 1}}
            else:
                payload = {"model": "gpt-4o-mini", "choices": [{"message": {"content": "from-jinx"}}],
                           "usage": {"prompt_tokens": 8, "completion_tokens": 2}}
            return JSONResp(payload)

        claude = from_dict({"participants": [{
            "id": "claude", "name": "Claude", "provider": "anthropic", "enabled": True,
            "key_env": "COUNCIL_TEST_ANTHROPIC", "model": "claude-haiku-4-5",
        }]}).participants[0]
        reply = AnthropicAdapter(claude, opener=opener).complete("sys", "hi", claude)
        self.assertEqual(reply.text, "from-claude")
        self.assertEqual(reply.prompt_tokens, 3)
        self.assertEqual(seen[-1].get_header("X-api-key"), os.environ["COUNCIL_TEST_ANTHROPIC"])

        jinx = from_dict({"participants": [{
            "id": "jinx", "name": "Jinx", "provider": "openai", "enabled": True,
            "key_env": "COUNCIL_TEST_OPENAI", "model": "gpt-4o-mini",
        }]}).participants[0]
        reply = OpenAICompatAdapter(jinx, opener=opener).complete("sys", "hi", jinx)
        self.assertEqual(reply.text, "from-jinx")
        self.assertEqual(reply.completion_tokens, 2)

        gemini = from_dict({"participants": [{
            "id": "gemini", "name": "Gemini", "provider": "gemini", "enabled": True,
            "key_env": "COUNCIL_TEST_GEMINI", "model": "gemini-2.5-flash",
        }]}).participants[0]
        reply = GeminiAdapter(gemini, opener=opener).complete("sys", "hi", gemini)
        self.assertEqual(reply.text, "from-gemini")
        self.assertEqual(reply.prompt_tokens, 4)
        self.assertIn("/models/gemini-2.5-flash:generateContent", seen[-1].full_url)
        self.assertNotIn("council-test-key", seen[-1].full_url)

    def test_codex_argv_is_read_only_and_jsonl_parses(self):
        seat = from_dict({"participants": [{
            "id": "codex", "name": "Codex", "provider": "codex", "enabled": True,
            "codex_profile": "current",
        }]}).participants[0]
        command = argv(seat)
        self.assertIn("read-only", command)
        self.assertIn("--json", command)
        self.assertNotIn("danger-full-access", command)
        self.assertNotIn("workspace-write", command)
        self.assertEqual(command[-1], "-")
        legacy = from_dict({"participants": [{
            "id": "codex", "name": "Codex", "provider": "codex", "enabled": True,
            "codex_profile": "legacy",
        }]}).participants[0]
        self.assertLess(argv(legacy).index("--sandbox"), argv(legacy).index("exec"))
        text, usage = parse_exec_output(
            '{"type":"thread.started","thread_id":"t"}\n'
            '{"type":"item.completed","item":{"type":"agent_message","text":"council note"}}\n'
            '{"type":"turn.completed","usage":{"input_tokens":12,"output_tokens":3}}\n'
        )
        self.assertEqual(text, "council note")
        self.assertEqual(usage["output_tokens"], 3)

    def test_cursor_launches_follows_up_and_posts_when_finished(self):
        script = _CursorScript()
        seat = from_dict({"participants": [{
            "id": "cursor", "name": "Cursor", "provider": "cursor", "enabled": True,
            "key_env": "COUNCIL_TEST_CURSOR", "cursor_mode": "plan", "auto_create_pr": False,
        }]}).participants[0]
        os.environ["COUNCIL_TEST_CURSOR"] = "council-test-key-cursor-ccc"
        self.addCleanup(os.environ.pop, "COUNCIL_TEST_CURSOR", None)
        adapter = CursorAdapter(seat, opener=script)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        poster = MemoryPoster()
        relay = Relay(
            from_dict({
                "enabled": True, "mode": "mentions", "max_turns": 4,
                "participants": [{
                    "id": "cursor", "name": "Cursor", "provider": "cursor", "enabled": True,
                    "key_env": "COUNCIL_TEST_CURSOR", "cursor_mode": "plan",
                }],
            }),
            {"cursor": adapter}, poster, root / "audit.jsonl", root / "state.json",
            clock=lambda: CLOCK,
        )
        relay.spend.day = DAY
        relay.spend.month = MONTH
        relay.handle(RoomMessage(1, "user", "@Cursor look", "council"))
        self.assertEqual(poster.posts, [])
        self.assertEqual(script.methods[0], ("POST", "/v1/agents"))
        body = script.bodies[0]
        self.assertFalse(body["autoCreatePR"])
        self.assertEqual(body["mode"], "plan")
        self.assertNotIn("repos", body)
        relay.poll_async()
        self.assertEqual(poster.posts, [])
        relay.poll_async()
        self.assertIn("cloud reply", poster.posts[-1]["text"])
        self.assertTrue(poster.posts[-1]["text"].startswith("[Cursor]"))
        blob = (root / "audit.jsonl").read_text()
        self.assertNotIn("council-test-key-cursor", blob)
        relay.handle(RoomMessage(2, "user", "@Cursor more", "council"))
        self.assertEqual(script.methods[-1], ("POST", "/v1/agents/bc-1/runs"))

    def test_stop_discards_a_finished_cloud_run(self):
        script = _CursorScript()
        os.environ["COUNCIL_TEST_CURSOR"] = "council-test-key-cursor-ccc"
        self.addCleanup(os.environ.pop, "COUNCIL_TEST_CURSOR", None)
        seat_raw = {
            "id": "cursor", "name": "Cursor", "provider": "cursor", "enabled": True,
            "key_env": "COUNCIL_TEST_CURSOR",
        }
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        poster = MemoryPoster()
        relay = Relay(
            from_dict({"enabled": True, "participants": [seat_raw]}),
            {"cursor": CursorAdapter(from_dict({"participants": [seat_raw]}).participants[0], opener=script)},
            poster, root / "audit.jsonl", root / "state.json", clock=lambda: CLOCK,
        )
        relay.spend.day = DAY
        relay.spend.month = MONTH
        relay.handle(RoomMessage(1, "user", "@Cursor go", "council"))
        relay.handle(RoomMessage(2, "user", "/stop", "council"))
        relay.poll_async()
        relay.poll_async()
        self.assertTrue(all(p["text"].startswith("[Council]") for p in poster.posts))
        self.assertTrue(any(row.get("status") == "discarded" for row in (
            json.loads(line) for line in (root / "audit.jsonl").read_text().splitlines()
        )))


class _CursorScript:
    def __init__(self):
        self.methods = []
        self.bodies = []
        self.run_status = ["RUNNING", "FINISHED"]

    def __call__(self, req, timeout=None):
        path = req.full_url.split("api.cursor.com", 1)[-1]
        body = json.loads(req.data.decode()) if req.data else None
        self.methods.append((req.get_method(), path.split("?", 1)[0]))
        self.bodies.append(body)
        auth = req.get_header("Authorization")
        if not auth or not auth.startswith("Bearer "):
            raise AssertionError("missing bearer")
        if req.get_method() == "POST" and path == "/v1/agents":
            payload = {"agent": {"id": "bc-1", "status": "ACTIVE"}, "run": {"id": "run-1"}}
        elif req.get_method() == "POST" and path.endswith("/runs"):
            payload = {"run": {"id": "run-2", "status": "CREATING"}}
        elif "/usage" in path:
            payload = {"totalUsage": {"inputTokens": 20, "outputTokens": 6, "totalTokens": 26}}
        elif "/runs/" in path:
            status = self.run_status.pop(0) if self.run_status else "FINISHED"
            payload = {"id": "run-1", "status": status,
                       "result": "cloud reply" if status == "FINISHED" else ""}
        else:
            payload = {"id": "bc-1", "status": "IDLE", "latestRunId": "run-1"}
        return JSONResp(payload)


class InotifyCase(unittest.TestCase):
    def test_append_wakes_the_relay(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        path = root / "messages.jsonl"
        path.write_text("", encoding="utf-8")
        fake = Fake()
        seat = _seat("local", "Local", "local", "COUNCIL_TEST_LOCAL")
        seat["base_url"] = "http://127.0.0.1:9/v1/chat/completions"
        cfg = from_dict({
            "enabled": True, "mode": "mentions", "participants": [seat],
        })
        relay = Relay(cfg, {"local": fake}, MemoryPoster(), root / "audit.jsonl", root / "state.json",
                      clock=lambda: CLOCK)
        relay.spend.day = DAY
        relay.spend.month = MONTH
        errors = []

        def run():
            try:
                serve(relay, path)
            except OSError as exc:
                errors.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        for _ in range(40):
            if relay.spend.bootstrapped or errors:
                break
            time.sleep(0.05)
        if errors or not relay.spend.bootstrapped:
            self.skipTest(f"inotify unavailable: {errors}")
        line = json.dumps({"role": "user", "text": "@Local hi", "session_id": "council"}) + "\n"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)
        for _ in range(40):
            if fake.calls:
                break
            time.sleep(0.05)
        relay.stop = True
        with path.open("a", encoding="utf-8") as handle:
            handle.write("\n")
        thread.join(2)
        self.assertTrue(fake.calls)
        self.assertIn("hi", fake.calls[0][2])


if __name__ == "__main__":
    unittest.main()
