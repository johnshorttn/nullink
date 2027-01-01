"""slack-events router: HTTP authentication, dedup, handoff budgets, ISAPI authorization and retry paths."""
import hashlib
import hmac
import http.client
import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="slack-events-test-")
os.environ.setdefault("SLACK_EVENTS_HOME", _TMP)
os.environ.setdefault("SLACK_EVENTS_STATE", _TMP)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "slack-events"))
se = importlib.import_module("slack_events")

SECRET = "router-test-secret"
OWNER, GUEST = "UOWNER", "UGUEST"


class RouterCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.brain = {"type": "chatgpt_bridge", "jobs_dir": str(self.dir / "jobs"), "state_dir": str(self.dir)}
        self.jinx = {"id": "jinx", "bot_user_id": "UJINX", "bot_id": "BJINX", "app_id": "AJINX", "brain": self.brain,
                     "isapi_allowed_users": [OWNER]}
        self.morc = {"id": "morc", "bot_user_id": "UMORC", "bot_id": "BMORC",
                     "brain": {"type": "nullink_room", "session": "room"}}
        self.reg = {"team_id": "T1", "bots": [self.jinx, self.morc]}
        self.slack = mock.Mock(side_effect=lambda token, method, params=None: {"ok": True, "ts": "9.9"})
        for name, value in {"STATE": self.dir, "DB_PATH": self.dir / "router.db", "registry": lambda: self.reg,
                            "NULLINK_MESSAGES": self.dir / "messages.jsonl", "bot_token": lambda bot: "token",
                            "signing_secret": lambda bot: SECRET, "slack": self.slack}.items():
            p = mock.patch.object(se, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(se.BridgeBrain, "ready", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        se.db_init()

    def posts(self):
        return [c.args[2]["text"] for c in self.slack.call_args_list if c.args[1] == "chat.postMessage"]

    def sql(self, statement, *args):
        con = se.db()
        try:
            return con.execute(statement, args).fetchall()
        finally:
            con.close()


class HttpTests(RouterCase):
    def setUp(self):
        super().setUp()
        srv = se.QuietServer(("127.0.0.1", 0), se.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]

    def post(self, secret=SECRET, age=0, signed=True, sent=None, **fields):
        body = json.dumps({"type": "event_callback", "team_id": "T1", "api_app_id": "AJINX", "event_id": "Ev1",
                           "event": {"type": "app_mention"}, **fields}).encode()
        ts = str(int(time.time()) - age)
        sig = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
        con = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            con.request("POST", "/slack/events/jinx", sent or body,
                        {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig} if signed else {})
            r = con.getresponse()
            return r.status, json.loads(r.read())
        finally:
            con.close()

    def queued(self):
        return self.sql("SELECT count(*) FROM inbox")[0][0]

    def test_valid_event_is_stored_once(self):
        self.assertEqual(self.post(), (200, {"ok": True}))
        self.assertEqual(self.post(), (200, {"ok": True, "dup": True}))
        self.assertEqual(self.queued(), 1)

    def test_bad_signatures_are_refused(self):
        for label, kw in {"wrong secret": {"secret": "other"}, "stale": {"age": se.SIG_MAX_SKEW + 5},
                          "future": {"age": -se.SIG_MAX_SKEW - 5}, "missing": {"signed": False},
                          "changed body": {"sent": b'{"type":"event_callback","team_id":"T1"}'}}.items():
            with self.subTest(label):
                self.assertEqual(self.post(**kw), (401, {"error": "bad_signature"}))
        self.assertEqual(self.queued(), 0)

    def test_no_signing_secret_fails_closed(self):
        with mock.patch.object(se, "signing_secret", lambda bot: None):
            self.assertEqual(self.post()[0], 401)
        self.assertEqual(self.queued(), 0)

    def test_wrong_team_and_app_are_refused(self):
        self.assertEqual(self.post(team_id="T2"), (403, {"error": "wrong_team"}))
        self.assertEqual(self.post(api_app_id="AOTHER"), (403, {"error": "wrong_app"}))
        self.assertEqual(self.queued(), 0)


class HandoffTests(RouterCase):
    def step(self, **kw):
        return se.handoff_step("C:1", "morc", "jinx", **kw)

    def test_hop_budget(self):
        self.reg.update(handoff_hop_budget=2, handoff_job_budget=10)
        corr = se.chain_start("C:1", "human:C:1", 600, OWNER)
        self.assertEqual([self.step() for _ in range(3)], [(corr, 1), (corr, 2), (None, "hop_budget_exhausted")])

    def test_job_budget(self):
        self.reg.update(handoff_hop_budget=4, handoff_job_budget=2)  # the human's own job counts as the first
        corr = se.chain_start("C:1", "human:C:1", 600, OWNER)
        self.assertEqual([self.step() for _ in range(2)], [(corr, 1), (None, "job_budget_exhausted")])

    def test_configured_budgets_are_capped(self):
        self.reg.update(handoff_hop_budget=99, handoff_job_budget=99)
        self.assertEqual(se._budgets(), (4, 10))

    def test_needs_an_unexpired_human_chain_and_an_allowed_edge(self):
        self.assertEqual(self.step(), (None, "no_human_chain"))
        se.chain_start("C:1", "human:C:1", -1, OWNER)
        self.assertEqual(self.step(), (None, "chain_expired"))
        se.chain_start("C:1", "human:C:2", 600, OWNER)
        self.assertEqual(self.step(msg_ts=time.time() + 700), (None, "chain_expired"))
        self.reg["handoff_edges"] = [["jinx", "morc"]]
        self.assertEqual(self.step(), (None, "edge_not_allowed"))

    def test_chain_user_is_nobody_once_humans_are_mixed(self):
        se.chain_start("C:1", "human:C:1", 600, OWNER)
        se.chain_start("C:1", "human:C:2", 600, OWNER)
        self.assertEqual(se.chain_get("C:1")["user"], OWNER)
        for ts, user in ((3, GUEST), (4, OWNER)):
            se.chain_start("C:1", f"human:C:{ts}", 600, user)
            self.assertEqual(se.chain_get("C:1")["user"], "")


class BridgeTests(RouterCase):
    def setUp(self):
        super().setUp()
        self.tools = mock.Mock()
        self.tools.extract.side_effect = lambda text: (
            "\n".join(l for l in text.splitlines() if not l.startswith("ISAPI:")),
            [{"op": l[6:].strip()} for l in text.splitlines() if l.startswith("ISAPI:")])
        self.tools.run.side_effect = lambda reqs, call: [call(r) for r in reqs]
        self.tools.format_results.return_value = "RESULTS"
        self.broker = mock.Mock()
        self.broker.call.return_value = {"ok": True}
        for name, value in (("_jinx_tools", self.tools), ("_isapi", self.broker)):
            p = mock.patch.object(se, name, value)
            p.start()
            self.addCleanup(p.stop)

    def mention(self, ts, user, thread_ts=None, **extra):
        ev = {"type": "app_mention", "channel": "C", "ts": ts, "user": user, "text": "hi", **extra}
        if thread_ts:
            ev["thread_ts"] = thread_ts
        se.handle_event(self.jinx, {"team_id": "T1", "event": ev})
        return se.make_ref("jinx", "C", ts)

    def answer(self, ref, text="Here.\nISAPI: vps.list"):
        """What the bridge writes -> the verdict of one router pass over it."""
        jobs = se.BridgeBrain.dirs(self.brain)
        self.result = jobs / "results" / f"{ref}.json"
        self.result.write_text(json.dumps({"request_key": ref, "runtime_id": "chatgpt-bridge:jinx", "idempotent": True,
                                           "state": "succeeded", "result": {"text": text}}))
        return self.process()

    def process(self):
        return se.process_result(self.jinx, self.brain, se.BridgeBrain.dirs(self.brain), self.result)

    def tool_calls(self):
        return [c.args[0]["op"] for c in self.broker.call.call_args_list if c.args[0]["op"] != "_ops"]

    def test_duplicate_message_creates_one_job(self):
        self.mention("1.0", OWNER)
        self.mention("1.0", OWNER)
        self.assertEqual(self.sql("SELECT count(*) FROM jobs"), [(1,)])

    def test_allowed_user_gets_tool_results(self):
        self.assertEqual(self.answer(self.mention("1.0", OWNER)), "post")
        self.assertEqual(self.tool_calls(), ["vps.list"])
        self.assertEqual(self.posts(), ["Here.\n\nRESULTS"])

    def test_other_users_never_reach_the_broker(self):
        self.answer(self.mention("1.0", GUEST))
        self.broker.call.assert_not_called()  # not even to build the tool hint for the prompt
        self.assertEqual(len(self.posts()), 1)
        self.assertNotIn("ISAPI:", self.posts()[0])
        self.assertIn("not available", self.posts()[0])

    def test_missing_or_malformed_allowlist_allows_nobody(self):
        for value in (None, [], OWNER, "*"):
            self.jinx["isapi_allowed_users"] = value
            with self.subTest(value):
                self.assertFalse(se.isapi_user_allowed(self.jinx, OWNER))
        self.assertFalse(se.isapi_user_allowed({"isapi_allowed_users": [""]}, ""))

    def test_handoff_acts_for_the_human_who_started_the_chain(self):
        for n, (humans, calls) in enumerate((((OWNER,), 1), ((GUEST,), 0), ((GUEST, OWNER), 0)), 1):
            with self.subTest(humans):
                self.broker.call.reset_mock()
                for i, user in enumerate(humans):
                    se.chain_start(f"C:{n}.0", f"human:C:{n}.{i}", 600, user)
                self.answer(self.mention(f"{n}.5", "UMORC", thread_ts=f"{n}.0", bot_id="BMORC"))
                self.assertEqual(len(self.tool_calls()), calls)

    def test_rate_limited_reply_keeps_its_text_and_runs_tools_once(self):
        ref = self.mention("1.0", OWNER)
        with mock.patch.object(se, "outbound_allowed", return_value=False):
            self.assertEqual([self.answer(ref), self.process(), self.process()], ["retry"] * 3)
        self.assertTrue(self.result.exists())
        self.tools.format_results.return_value = "DIFFERENT"
        self.assertEqual(self.process(), "post")
        self.assertEqual(self.tool_calls(), ["vps.list"])
        self.assertEqual(self.posts(), ["Here.\n\nRESULTS"])
        self.assertFalse(self.result.exists())
        self.assertEqual(self.sql("SELECT state, final_text FROM jobs"), [("posted", None)])

    def test_slack_429_is_retried(self):
        ref = self.mention("1.0", OWNER)
        self.slack.side_effect = lambda *a: {"ok": False, "error": "http_429"}
        self.assertEqual(self.answer(ref), "retry")
        self.slack.side_effect = lambda *a: {"ok": True, "ts": "9.9"}
        self.assertEqual(self.process(), "post")
        self.assertEqual(self.tool_calls(), ["vps.list"])

    def test_old_database_is_migrated(self):
        for table, cols in (("jobs", ("user", "final_text")), ("handoffs", ("user",))):
            for col in cols:
                self.sql(f"ALTER TABLE {table} DROP COLUMN {col}")
        se.db_init()
        self.assertEqual(self.answer(self.mention("1.0", OWNER)), "post")


class RelayTests(RouterCase):
    def setUp(self):
        super().setUp()
        for n in (1, 2):
            se.save_ref({"ref": f"s00000{n}", "bot": "morc", "channel": "C", "reply_thread_ts": "1.0"})
        rows = [{"session_id": "room", "role": "user", "text": "caf\u00e9"}] + [
            {"session_id": "room", "role": "assistant", "text": f"slack s00000{n}: answer {n}"} for n in (1, 2)]
        self.lines = [json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in rows]
        se.NULLINK_MESSAGES.write_bytes(b"".join(self.lines))
        self.size = sum(map(len, self.lines))

    def test_offset_stops_in_front_of_an_unsent_reply(self):
        with mock.patch.object(se, "outbound_allowed", side_effect=[True, False]):
            offset = se.relay_once(0)
        self.assertEqual(offset, len(self.lines[0]) + len(self.lines[1]))
        self.assertEqual(se.relay_once(offset), self.size)
        self.assertEqual(self.posts(), ["answer 1", "answer 2"])

    def test_restart_from_an_old_offset_does_not_repost(self):
        self.assertEqual(se.relay_once(0), self.size)
        self.assertEqual(se.relay_once(0), self.size)
        self.assertEqual(self.posts(), ["answer 1", "answer 2"])

    def test_permanent_failure_does_not_block_later_replies(self):
        self.slack.side_effect = lambda *a: {"ok": False, "error": "channel_not_found"}
        self.assertEqual(se.relay_once(0), self.size)

    def test_incomplete_line_waits(self):
        with se.NULLINK_MESSAGES.open("ab") as f:
            f.write(b'{"partial"')
        self.assertEqual(se.relay_once(0), self.size)


if __name__ == "__main__":
    unittest.main()
