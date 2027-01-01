"""Council relay: signals, shared state, stuck cloud runs, failed-call charges, and Codex isolation."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path

from council_relay.adapters.codex import argv
from council_relay.adapters.cursor import CursorAdapter, CursorPoll
from council_relay.config import from_dict
from council_relay.http_json import ProviderError, request_json
from council_relay.policy import RoomMessage
from council_relay.relay import ASYNC_MAX_AGE_SEC, ASYNC_MAX_FAILING_SEC, Relay, StateError
from tests import test_council_relay as base
from tests.test_council_relay import CLOCK, Fake, JSONResp, _seat

ROOT = Path(__file__).resolve().parents[1]


class Failing(Fake):
    def __init__(self, exc):
        super().__init__()
        self.exc = exc

    def complete(self, system, transcript, participant):
        raise self.exc


class Cloud:
    kind = "async"

    def __init__(self):
        self.result = CursorPoll("pending")
        self.submits = []
        self.submit_error = None

    def submit(self, prompt, seat, agent_id):
        self.submits.append(agent_id)
        if self.submit_error:
            raise self.submit_error
        return {"agent_id": "a1", "run_id": f"r{len(self.submits)}"}

    def poll(self, seat, agent_id, run_id):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def agent_status(self, seat, agent_id):
        return "IDLE"


class ReliabilityCase(unittest.TestCase):
    setUp = base.RelayCase.setUp
    _clear_env = base.RelayCase._clear_env
    user = base.RelayCase.user
    make = base.RelayCase.make
    audits = base.RelayCase.audits

    def cloud(self):
        cloud = Cloud()
        relay = self.make(seats=[_seat("cursor", "Cursor", "cursor", "COUNCIL_TEST_CURSOR")],
                          fakes={"cursor": cloud})
        self.now = CLOCK
        relay.clock = lambda: self.now
        relay.handle(self.user("@Cursor look"))
        self.assertIn("cursor", relay.spend.async_runs)
        return relay, cloud

    # ---- failed calls and the caps
    def test_unknown_outcome_keeps_the_reservation(self):
        for exc in (TimeoutError("read"), ProviderError(500, "x"), ProviderError(408, "x"), ProviderError("timeout", "x")):
            with self.subTest(exc=exc):
                relay = self.make(fakes={"claude": Failing(exc)})
                before = relay.spend.room_day_usd
                relay.handle(self.user("@Claude hi"))
                self.assertGreater(relay.spend.room_day_usd, before)
                self.assertGreater(self.audits()[-1]["cost_usd"], 0)

    def test_refused_or_unsent_call_is_released(self):
        for exc in (ProviderError(401, "x"), ProviderError(429, "x"), ProviderError("network", "x", unsent=True),
                    FileNotFoundError("codex"), RuntimeError("missing_key")):
            with self.subTest(exc=exc):
                relay = self.make(fakes={"claude": Failing(exc)})
                before = relay.spend.room_day_usd
                relay.handle(self.user("@Claude hi"))
                self.assertAlmostEqual(relay.spend.room_day_usd, before)

    def test_repeated_timeouts_reach_the_cap(self):
        relay = self.make(fakes={"claude": Failing(TimeoutError())}, room_daily_usd=0.0004, rate_limit=50)
        for _ in range(10):
            relay.handle(self.user("@Claude hi"))
        self.assertTrue(any(row.get("reason") == "cap_room_daily" for row in self.audits()))

    def test_success_is_settled_to_actual_usage(self):
        relay = self.make()
        relay.handle(self.user("@Claude hi"))
        self.assertAlmostEqual(relay.spend.room_day_usd, (10 * 1.0 + 5 * 5.0) / 1e6)

    def test_reservation_is_on_disk_during_the_call(self):
        seen = []

        class Peek(Fake):
            def complete(inner, *args):
                seen.append(json.loads((self.root / "state.json").read_text())["room_day_usd"])
                return super().complete(*args)

        self.make(fakes={"claude": Peek()}).handle(self.user("@Claude hi"))
        self.assertGreater(seen[0], 0)

    def test_connection_refused_is_unsent_and_a_reset_is_not(self):
        for reason, unsent in ((ConnectionRefusedError(), True), (socket.gaierror(), True), (ConnectionResetError(), False)):
            def opener(req, timeout=None):
                raise urllib.error.URLError(reason)
            with self.assertRaises(ProviderError) as caught:
                request_json("POST", "https://api.example/v1", {}, {}, 5, opener=opener)
            self.assertEqual(caught.exception.unsent, unsent)

    # ---- cloud runs
    def test_failed_run_charges_usage_or_keeps_the_reservation(self):
        relay, cloud = self.cloud()
        reserved = relay.spend.room_day_usd
        cloud.result = CursorPoll("error", detail="ERROR")
        relay.poll_async()
        self.assertEqual(relay.spend.async_runs, {})
        self.assertAlmostEqual(relay.spend.room_day_usd, reserved)
        relay.handle(self.user("@Cursor again"))
        cloud.result = CursorPoll("error", detail="ERROR", prompt_tokens=1000, completion_tokens=0)
        relay.poll_async()
        self.assertAlmostEqual(relay.spend.room_day_usd, reserved + 1000 * 3.0 / 1e6)

    def test_cursor_reports_usage_of_a_failed_run(self):
        def opener(req, timeout=None):
            if "/usage" in req.full_url:
                return JSONResp({"totalUsage": {"inputTokens": 7, "outputTokens": 3}})
            return JSONResp({"status": "EXPIRED"})
        seat = from_dict({"participants": [_seat("cursor", "Cursor", "cursor", "COUNCIL_TEST_CURSOR")]}).participants[0]
        poll = CursorAdapter(seat, opener=opener).poll(seat, "a", "r")
        self.assertEqual((poll.state, poll.detail, poll.prompt_tokens, poll.completion_tokens), ("error", "EXPIRED", 7, 3))

    def test_deleted_run_frees_the_seat(self):
        relay, cloud = self.cloud()
        reserved = relay.spend.room_day_usd
        cloud.result = ProviderError(404, "gone")
        relay.poll_async()
        self.assertEqual((relay.spend.async_runs, relay.spend.async_agents), ({}, {}))
        self.assertAlmostEqual(relay.spend.room_day_usd, reserved)
        self.assertIn("dropped", self.poster.posts[-1]["text"])
        relay.handle(self.user("@Cursor again"))
        self.assertEqual(cloud.submits, [None, None])

    def test_outage_is_tolerated_then_dropped(self):
        relay, cloud = self.cloud()
        cloud.result = ProviderError(503, "down")
        relay.poll_async()
        self.now += ASYNC_MAX_FAILING_SEC - 1
        relay.poll_async()
        self.assertEqual(relay.spend.async_runs["cursor"]["failures"], 2)
        cloud.result = CursorPoll("pending")
        relay.poll_async()  # a good poll ends the failing streak
        cloud.result = ProviderError(503, "down")
        self.now += 2
        relay.poll_async()
        self.assertIn("cursor", relay.spend.async_runs)
        self.now += ASYNC_MAX_FAILING_SEC
        relay.poll_async()
        self.assertNotIn("cursor", relay.spend.async_runs)

    def test_run_has_a_maximum_age_even_from_an_old_state_file(self):
        relay, _cloud = self.cloud()
        relay.spend.async_runs["cursor"].pop("submitted_at")
        relay.poll_async()
        self.assertIn("cursor", relay.spend.async_runs)
        self.now += ASYNC_MAX_AGE_SEC
        relay.poll_async()
        self.assertNotIn("cursor", relay.spend.async_runs)

    def test_deleted_agent_is_forgotten_on_submit(self):
        relay, cloud = self.cloud()
        cloud.result = CursorPoll("done", text="hi", prompt_tokens=1, completion_tokens=1)
        relay.poll_async()
        cloud.submit_error = ProviderError(404, "gone")
        relay.handle(self.user("@Cursor more"))
        cloud.submit_error = None
        relay.handle(self.user("@Cursor more"))
        self.assertEqual(cloud.submits, [None, "a1", None])

    # ---- state file
    def test_concurrent_saves_do_not_collide(self):
        relay = self.make()
        errors = []

        def work():
            try:
                for n in range(60):
                    with relay.lock:
                        relay.spend.sub_seat_day[f"s{threading.get_ident()}-{n}"] = n
                    relay.save()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(json.loads((self.root / "state.json").read_text())["sub_seat_day"]), 360)
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith("state.json.")], [])
        self.assertEqual((self.root / "state.json").stat().st_mode & 0o777, 0o600)

    def test_drain_waits_for_a_worker_holding_the_state(self):
        relay = self.make()
        path = self.root / "messages.jsonl"
        path.write_text("")
        relay.bootstrap(path)
        thread = threading.Thread(target=relay.drain, args=(path,))
        with relay.lock:
            thread.start()
            thread.join(0.2)
            self.assertTrue(thread.is_alive())
        thread.join(5)
        self.assertFalse(thread.is_alive())

    def test_unusable_state_file_stops_startup(self):
        relay = self.make()
        for bad in ("", '{"halted": tr', "[]", '{"offset": "x"}'):
            with self.subTest(bad=bad):
                (self.root / "state.json").write_text(bad)
                with self.assertRaises(StateError):
                    Relay(relay.cfg, {}, self.poster, self.root / "a", self.root / "state.json")
                self.assertEqual((self.root / "state.json").read_text(), bad)
        (self.root / "state.json").unlink()
        Relay(relay.cfg, {}, self.poster, self.root / "a", self.root / "state.json")

    # ---- Codex
    def test_codex_has_no_tools_in_either_profile(self):
        for profile in ("current", "legacy"):
            seat = from_dict({"participants": [{"id": "codex", "name": "Codex", "provider": "codex",
                                                "codex_profile": profile}]}).participants[0]
            command = argv(seat)
            for flag in ("features.shell_tool=false", "features.view_image=false", 'web_search="disabled"'):
                self.assertEqual(command[command.index(flag) - 1], "-c")
            self.assertLess(command.index("exec"), command.index("features.shell_tool=false"))
            self.assertEqual(command[-1], "-")

    def test_posted_text_never_contains_a_configured_key(self):
        key = self._env["COUNCIL_TEST_OPENAI"]
        relay = self.make(fakes={"claude": Fake(texts=[f"found {key} in a risk-adjusted, key-management file"])})
        relay.handle(self.user("@Claude hi"))
        self.assertEqual(self.poster.posts[-1]["text"],
                         "[Claude] found [redacted] in a risk-adjusted, key-management file")


@unittest.skipUnless(sys.platform == "linux", "inotify")
class SignalCase(unittest.TestCase):
    def test_idle_relay_acts_on_sighup_and_sigterm(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "messages.jsonl").write_text("")
            config = root / "config.json"
            config.write_text(json.dumps({"enabled": True, "participants": []}))
            env = {**os.environ, "NULLINK_MESSAGES": str(root / "messages.jsonl"), "COUNCIL_STATE_DIR": str(root / "state")}
            proc = subprocess.Popen([sys.executable, "-m", "council_relay", "--config", str(config)],
                                    cwd=ROOT, env=env, stderr=subprocess.PIPE, text=True)
            lines = []
            reader = threading.Thread(target=lambda: lines.extend(iter(proc.stderr.readline, "")), daemon=True)
            reader.start()

            def wait(check):
                end = time.time() + 10
                while time.time() < end and not check():
                    time.sleep(0.05)
                self.assertTrue(check(), lines)

            try:
                wait(lambda: (root / "state" / "state.json").exists())
                time.sleep(0.5)  # let it block in select()
                config.write_text(json.dumps({"enabled": False, "participants": []}))
                proc.send_signal(signal.SIGHUP)
                wait(lambda: any("reloaded enabled=False" in line for line in lines))
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                reader.join(2)
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
