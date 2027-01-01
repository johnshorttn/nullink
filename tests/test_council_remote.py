"""Subscription CLIs over SSH: allowlist, queue, turn caps, signed-out and plan limit."""
from __future__ import annotations

import json
import subprocess
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from council_relay.adapters import SshSeat
from council_relay.config import from_dict, load
from council_relay.policy import RoomMessage
from council_relay.relay import Relay
from council_relay.remote_runner import CODEX_NO_TOOLS, argv_for, execute
from council_relay.ssh_cli import REMOTE_COMMAND, MachineQueue, ssh_argv

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "deploy" / "council-relay.config.example.json"
CLOCK = datetime(2026, 12, 9, 15, tzinfo=timezone.utc).timestamp()
DAY = "2026-12-09"
MONTH = "2026-12"
SHELLISH = 'hello $(calc.exe) & del /q C:\\Windows & whoami'


def _machine(**overrides):
    raw = {
        "enabled": True,
        "host": "nullwin1",
        "user": "council",
        "identity_file": "/etc/nullink-council/keys/nullwin1_ed25519",
        "known_hosts": "/etc/nullink-council/known_hosts",
        "concurrency": 1,
        "queue_max": 4,
        "timeout_seconds": 30,
    }
    raw.update(overrides)
    return raw


def _seat():
    return {
        "id": "codex", "name": "Codex", "provider": "codex", "enabled": True,
        "via": "ssh", "machine": "nullwin1", "persona": "Codex persona",
    }


class RunnerTests(unittest.TestCase):
    def test_argv_is_fixed_and_prompt_stays_on_stdin(self):
        binaries = {
            "codex": r"C:\Tools\codex.exe",
            "claude": r"C:\Tools\claude.exe",
            "gemini": r"C:\Tools\gemini.exe",
            "cursor": r"C:\Tools\agent.exe",
        }
        seen = []

        def run(argv, prompt, timeout, workdir):
            seen.append((argv, prompt))
            self.assertNotIn(SHELLISH, " ".join(argv))
            self.assertEqual(prompt, SHELLISH)
            if argv[0].endswith("codex.exe"):
                body = json.dumps({
                    "type": "item.completed",
                    "item": {"type": "agent_message", "text": "from-codex"},
                })
                return 0, body + "\n", ""
            if argv[0].endswith("gemini.exe"):
                return 0, json.dumps({"response": "from-gemini"}), ""
            return 0, "from-cli", ""

        for tool, binary in binaries.items():
            result = execute({"tool": tool, "prompt": SHELLISH}, binaries, run)
            self.assertEqual(result["status"], "ok", result)
        self.assertIn("--sandbox", seen[0][0])
        self.assertIn("read-only", seen[0][0])
        self.assertIn("dontAsk", seen[1][0])
        self.assertIn("--tools", seen[1][0])
        self.assertNotIn("--yolo", seen[2][0])
        self.assertIn("ask", seen[3][0])
        self.assertNotIn("--force", seen[3][0])

    def test_codex_runs_without_tools(self):
        argv = argv_for("codex", r"C:\Tools\codex.exe")
        self.assertIn(" ".join(CODEX_NO_TOOLS), " ".join(argv))
        for name in ("shell_tool", "unified_exec", "view_image"):
            self.assertIn(f"features.{name}=false", argv)
        self.assertEqual(argv[-1], "-")

    def test_signed_out_plan_limit_and_refusal(self):
        def boom(argv, prompt, timeout, workdir):
            if "login" in prompt:
                return 1, "", "Please run codex login"
            return 1, "rate limit reached", ""

        signed = execute(
            {"tool": "codex", "prompt": "login please"},
            {"codex": r"C:\Tools\codex.exe"}, boom,
        )
        self.assertEqual(signed["status"], "signed_out")
        limited = execute(
            {"tool": "codex", "prompt": "a normal question"},
            {"codex": r"C:\Tools\codex.exe"}, boom,
        )
        self.assertEqual(limited["status"], "plan_limit")
        called = []

        def no(argv, prompt, timeout, workdir):
            called.append(argv)
            return 0, "nope", ""

        refused = execute({"tool": "bash", "prompt": "rm -rf /"}, {"codex": "codex.exe"}, no)
        self.assertEqual(refused["detail"], "tool_not_allowed")
        self.assertEqual(called, [])
        shim = execute(
            {"tool": "claude", "prompt": "hi"},
            {"claude": r"C:\Tools\claude.cmd"}, no,
        )
        self.assertEqual(shim["detail"], "batch_shim_refused")
        self.assertEqual(called, [])
        with self.assertRaises(ValueError):
            argv_for("codex", r"C:\Tools\codex.cmd")

    def test_success_text_that_mentions_a_limit_is_still_ok(self):
        def run(argv, prompt, timeout, workdir):
            line = json.dumps({
                "type": "item.completed",
                "item": {"type": "agent_message", "text": "The rate limit docs are in the README."},
            })
            return 0, line + "\n", ""

        result = execute({"tool": "codex", "prompt": "where are the docs?"}, {"codex": "codex.exe"}, run)
        self.assertEqual(result["status"], "ok")
        self.assertIn("README", result["text"])

    def test_timeout_is_a_status_not_a_shell(self):
        def run(argv, prompt, timeout, workdir):
            raise subprocess.TimeoutExpired(argv, timeout)

        result = execute({"tool": "gemini", "prompt": SHELLISH}, {"gemini": "gemini.exe"}, run)
        self.assertEqual(result["status"], "timeout")
        self.assertNotIn(SHELLISH, json.dumps(result))


class SshArgvTests(unittest.TestCase):
    def test_remote_command_is_fixed_and_host_is_strict(self):
        cfg = from_dict({"machines": {"nullwin1": _machine()}, "participants": []})
        argv = ssh_argv(cfg.machine_for("nullwin1"))
        self.assertEqual(argv[-1], REMOTE_COMMAND)
        self.assertEqual(argv[-2], "council@nullwin1")
        self.assertNotIn(SHELLISH, " ".join(argv))
        self.assertIn("BatchMode=yes", argv)
        with self.assertRaises(ValueError):
            from_dict({"machines": {"bad": _machine(host="nullwin1;calc")}, "participants": []})
        with self.assertRaises(ValueError):
            from_dict({"machines": {"bad": _machine(user="council & admin")}, "participants": []})


class QueueTests(unittest.TestCase):
    def test_concurrency_is_one_and_the_queue_has_a_cap(self):
        queue = MachineQueue(concurrency=8, max_pending=1, inline=False)
        self.assertEqual(queue.concurrency, 2)
        queue = MachineQueue(concurrency=1, max_pending=1, inline=False)
        started = threading.Event()
        release = threading.Event()

        def job():
            started.set()
            release.wait(3)

        self.assertTrue(queue.submit(job))
        self.assertTrue(started.wait(2))
        self.assertFalse(queue.submit(job))
        release.set()
        for thread in queue.threads:
            thread.join(2)
            self.assertFalse(thread.is_alive())


class RelaySshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.calls = []
        self.poster_posts = []
        self._ids = 10000

    def poster(self):
        class P:
            def __init__(self, outer):
                self.outer = outer

            def post(self, agent, text):
                self.outer._ids += 1
                msg = {"id": self.outer._ids, "role": "agent", "text": f"[{agent}] {text}", "session_id": "council"}
                self.outer.poster_posts.append(msg)
                return msg
        return P(self)

    def relay(self, transport, inline=True, **machine_overrides):
        cfg = from_dict({
            "enabled": True,
            "mode": "mentions",
            "subscription_daily_turns": 2,
            "subscription_seat_daily_turns": 2,
            "subscription_monthly_turns": 5,
            "room_daily_usd": 0.50,
            "machines": {"nullwin1": _machine(**machine_overrides)},
            "participants": [_seat()],
        })
        relay = Relay(
            cfg, {"codex": SshSeat()}, self.poster(),
            self.root / "audit.jsonl", self.root / "state.json",
            clock=lambda: CLOCK, transport=transport, inline_remote=inline,
        )
        relay.spend.day = DAY
        relay.spend.month = MONTH
        return relay

    def user(self, text, n):
        return RoomMessage(n, "user", text, "council")

    def test_mention_runs_ssh_and_counts_a_turn_not_dollars(self):
        def transport(machine, tool, prompt, timeout):
            self.calls.append((tool, prompt, machine.host))
            return {"status": "ok", "text": "from the subscription"}

        relay = self.relay(transport)
        relay.spend.room_day_usd = 0.50
        relay.handle(self.user("hello", 1))
        self.assertEqual(self.calls, [])
        relay.handle(self.user(f"@Codex {SHELLISH}", 2))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], "codex")
        self.assertIn(SHELLISH, self.calls[0][1])
        self.assertIn("Codex persona", self.calls[0][1])
        self.assertEqual(relay.spend.sub_day_turns, 1)
        self.assertEqual(relay.spend.room_day_usd, 0.50)
        self.assertTrue(self.poster_posts[-1]["text"].startswith("[Codex] from the subscription"))
        blob = (self.root / "audit.jsonl").read_text()
        self.assertNotIn(SHELLISH, blob)
        relay.handle(RoomMessage(self.poster_posts[-1]["id"], "agent", self.poster_posts[-1]["text"], "council"))
        self.assertEqual(len(self.calls), 1)

    def test_stop_blocks_the_cli(self):
        def transport(machine, tool, prompt, timeout):
            self.calls.append(tool)
            return {"status": "ok", "text": "nope"}

        relay = self.relay(transport)
        relay.handle(self.user("/stop", 1))
        relay.handle(self.user("@Codex hi", 2))
        self.assertEqual(self.calls, [])

    def test_signed_out_posts_council_and_can_be_retried(self):
        def transport(machine, tool, prompt, timeout):
            self.calls.append(prompt)
            return {"status": "signed_out", "detail": "Please run codex login"}

        relay = self.relay(transport)
        relay.handle(self.user("@Codex hi", 1))
        relay.handle(self.user("@Codex again", 2))
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(relay.spend.sub_day_turns, 0)
        notes = [p["text"] for p in self.poster_posts if p["text"].startswith("[Council]")]
        self.assertTrue(any("signed out" in note for note in notes))
        self.assertTrue(all(not p["text"].startswith("[Codex]") for p in self.poster_posts))

    def test_plan_limit_quiets_the_seat_for_the_day(self):
        def transport(machine, tool, prompt, timeout):
            self.calls.append(prompt)
            return {"status": "plan_limit", "detail": "usage limit"}

        relay = self.relay(transport)
        relay.handle(self.user("@Codex hi", 1))
        relay.handle(self.user("@Codex again", 2))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(relay.spend.sub_day_turns, 1)
        self.assertEqual(relay.spend.sub_blocked.get("codex"), DAY)
        self.assertTrue(any("subscription limit" in p["text"] for p in self.poster_posts))

    def test_timeout_posts_council_and_counts_a_turn(self):
        def transport(machine, tool, prompt, timeout):
            return {"status": "timeout"}

        relay = self.relay(transport)
        relay.handle(self.user("@Codex hi", 1))
        self.assertEqual(relay.spend.sub_day_turns, 1)
        self.assertTrue(any("timed out" in p["text"] for p in self.poster_posts))
        self.assertTrue(all(not p["text"].startswith("[Codex]") for p in self.poster_posts))

    def test_turn_cap_blocks_before_ssh(self):
        def transport(machine, tool, prompt, timeout):
            self.calls.append(prompt)
            return {"status": "ok", "text": "ok"}

        relay = self.relay(transport)
        relay.spend.sub_day_turns = 2
        relay.handle(self.user("@Codex hi", 1))
        self.assertEqual(self.calls, [])
        self.assertTrue(any("turn cap" in p["text"].lower() for p in self.poster_posts))

    def test_queue_full(self):
        started = threading.Event()
        release = threading.Event()

        def transport(machine, tool, prompt, timeout):
            self.calls.append(prompt)
            started.set()
            release.wait(3)
            return {"status": "ok", "text": "late"}

        relay = self.relay(transport, inline=False, queue_max=1)
        relay.handle(self.user("@Codex first", 1))
        self.assertTrue(started.wait(2))
        relay.handle(self.user("@Codex second", 2))
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(any("queue is full" in p["text"] for p in self.poster_posts))
        release.set()
        for thread in relay.queues["nullwin1"].threads:
            thread.join(2)

    def test_example_ssh_seats_ship_disabled(self):
        cfg = load(EXAMPLE)
        machine = cfg.machine_for("nullwin1")
        self.assertIsNotNone(machine)
        self.assertFalse(machine.enabled)
        self.assertEqual(machine.concurrency, 1)
        for seat in cfg.participants:
            if seat.provider in ("anthropic", "codex", "gemini", "cursor"):
                self.assertEqual(seat.via, "api")
                self.assertFalse(seat.subscription)
            self.assertFalse(seat.enabled)


if __name__ == "__main__":
    unittest.main()
