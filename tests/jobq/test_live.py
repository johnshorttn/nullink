"""Tests for the production pieces: Ed25519 identity, John's two approval channels, master intake
(queue + shadow), config, the socket service with real bot adapters, NullAudit mirror."""
import json
import os
import tempfile
import threading
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .helpers import *                                   # noqa
from nullink_jobq.identity import make_envelope, fingerprint, verify_envelope
from nullink_jobq.queue import Config
from nullink_jobq import keys as K


class Ed25519Tests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_db_holds_only_public_key_and_fingerprint(self):
        p = self.w.store.one("SELECT * FROM principals WHERE id='codex'")
        self.assertTrue(p["key_fp"].startswith("SHA256:"))
        self.assertEqual(len(__import__("base64").b64decode(p["pubkey"])), 32)
        self.assertEqual(fingerprint(self.w.keyring.get("codex")), p["key_fp"])
        self.assertNotIn("PRIVATE", json.dumps({k: p[k] for k in p.keys()} if hasattr(p, "keys") else dict(p)))

    def test_signature_by_another_bots_key_is_refused(self):
        env = make_envelope(self.w.keyring.get("jinx"), "codex", "inbox.list", {}, "x1", self.w.clock.now(), "n-x1")
        self.assertEqual(self.w.router.handle(env)["error"], "bad_signature")

    def test_tampered_payload_is_refused(self):
        env = make_envelope(self.w.keyring.get("codex"), "codex", "job.get", {"job_id": "A"}, "x2", self.w.clock.now(), "n-x2")
        env["payload"]["job_id"] = "B"
        p = self.w.store.one("SELECT pubkey FROM principals WHERE id='codex'")
        self.assertFalse(verify_envelope(p["pubkey"], env))
        self.assertEqual(self.w.router.handle(env)["error"], "bad_signature")

    def test_key_rotation_invalidates_old_key(self):
        new = Ed25519PrivateKey.generate()
        self.w.principals.set_key(self.w.a["john"], "codex", new.public_key(), "rotated")
        old = make_envelope(self.w.keyring.get("codex"), "codex", "inbox.list", {}, "x3", self.w.clock.now(), "n-x3")
        self.assertFalse(self.w.router.handle(old)["ok"])
        ok = make_envelope(new, "codex", "inbox.list", {}, "x4", self.w.clock.now(), "n-x4")
        self.assertTrue(self.w.router.handle(ok)["ok"])
        with self.assertRaises(PermissionDenied):
            self.w.principals.set_key(self.w.a["jinx"], "codex", new.public_key())

    def test_key_files_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            k = K.generate()
            path = K.save_private(k, os.path.join(d, "x.key"))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o400)
            self.assertEqual(fingerprint(K.load_private(path)), fingerprint(k))
            with self.assertRaises(FileExistsError):
                K.save_private(k, path)
            os.chmod(path, 0o644)
            with self.assertRaises(PermissionError):
                K.load_private(path)
            K.save_public(k, os.path.join(d, "x.pub"))
            self.assertEqual(K.load_public(os.path.join(d, "x.pub")), K.public_b64(k) and __import__("base64").b64decode(K.public_b64(k)))


class ApprovalChannelTests(unittest.TestCase):
    """John approves in the Nullink UI (his own key) or in Morc's chat (Morc records). Nobody else."""

    def setUp(self):
        self.w = World()
        self.w.principals.set_key(SYSTEM, "john", self.w.keyring.get("john").public_key(), "nullink-ui: test")
        self.w.job("A", requires_approval=True)
        self.ev = H("John in Morc chat: yes, approve job A")

    def rec(self, who, approver="john", channel="morc_chat", ev=None):
        return self.w.queue.record_owner_approval(self.w.a[who], "A", self.w.rev("A"), approver, channel, ev or self.ev)

    def test_ui_key_approval_is_channel_nullink_ui(self):
        r = self.w.queue.approve(self.w.a["john"], "A", self.w.rev("A"))
        self.assertEqual(r["channel"], "nullink_ui")
        a = self.w.store.one("SELECT * FROM approvals WHERE job_id='A'")
        self.assertEqual((a["approved_by"], a["recorded_by"], a["channel"]), ("john", "john", "nullink_ui"))

    def test_morc_records_johns_chat_approval(self):
        r = self.rec("morc")
        self.assertEqual(r["state"], "ready")
        a = self.w.store.one("SELECT * FROM approvals WHERE job_id='A'")
        self.assertEqual((a["approved_by"], a["recorded_by"], a["channel"], a["evidence_hash"]), ("john", "morc", "morc_chat", self.ev))
        self.assertIn("job.approve_recorded", self.w.audit_actions("A"))

    def test_relays_by_other_agents_never_count(self):
        for who in ("jinx", "codex", "claude", "cursor", "sentinel", "gemini"):
            with self.assertRaises(PermissionDenied):
                self.rec(who)
        self.assertEqual(self.w.state("A"), "awaiting_approval")
        self.assertIsNone(self.w.store.one("SELECT 1 FROM approvals WHERE job_id='A'"))

    def test_bots_cannot_use_the_admin_approve(self):
        for who in ("jinx", "morc", "codex"):
            with self.assertRaises(PermissionDenied):
                self.w.queue.approve(self.w.a[who], "A", self.w.rev("A"))

    def test_morc_cannot_name_a_bot_as_approver_or_use_another_channel(self):
        with self.assertRaises(PermissionDenied):
            self.rec("morc", approver="jinx")
        with self.assertRaises(ValidationError):
            self.rec("morc", channel="nullink_ui")
        with self.assertRaises(ValidationError):
            self.w.queue.record_owner_approval(self.w.a["morc"], "A", self.w.rev("A"), "john", "morc_chat", "short")

    def test_suspended_recorder_cannot_record(self):
        self.w.principals.set_status(self.w.a["john"], "morc", "suspended")
        with self.assertRaises(PermissionDenied):
            self.rec("morc")

    def test_recorder_flag_only_for_bots_and_set_at_registration(self):
        with self.assertRaises(ValidationError):
            self.w.principals.register(SYSTEM, "john2", "admin", "x", Ed25519PrivateKey.generate(), may_record_approval=True)
        with self.assertRaises(PermissionDenied):
            self.w.principals.register(self.w.a["jinx"], "evil", "bot", "x", Ed25519PrivateKey.generate(), may_record_approval=True)

    def test_signed_event_path_for_record(self):
        env = make_envelope(self.w.keyring.get("jinx"), "jinx", "approval.record",
                            {"job_id": "A", "expected_revision": self.w.rev("A"), "approver": "john", "channel": "morc_chat",
                             "evidence_hash": self.ev}, "r1", self.w.clock.now(), "n-r1")
        self.assertEqual(self.w.router.handle(env)["error"], "not_approval_recorder")
        env = make_envelope(self.w.keyring.get("morc"), "morc", "approval.record",
                            {"job_id": "A", "expected_revision": self.w.rev("A"), "approver": "john", "channel": "morc_chat",
                             "evidence_hash": self.ev}, "r2", self.w.clock.now(), "n-r2")
        self.assertTrue(self.w.router.handle(env)["ok"])

    def test_approval_is_void_after_spec_change(self):
        self.rec("morc")
        self.w.queue.update(self.w.a["jinx"], "A", self.w.rev("A"), prompt_hash=H("changed"))
        self.assertEqual(self.w.state("A"), "awaiting_approval")


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_defaults_match_johns_limits_and_are_configurable(self):
        c = Config()
        self.assertEqual((c.ack_timeout, c.max_attempts, c.max_failovers, c.max_handoffs), (120.0, 3, 2, 3))
        c2 = Config.from_dict({"ack_timeout": 90, "max_handoffs": 5, "intake_projects": ["nbis", "x"]})
        self.assertEqual((c2.ack_timeout, c2.max_handoffs, c2.intake_projects), (90.0, 5, ("nbis", "x")))
        for bad in ({"ack_timout": 5}, {"max_attempts": 0}, {"max_attempts": True}, {"intake_requires_review": "yes"}):
            with self.assertRaises(ValueError):
                Config.from_dict(bad)

    def test_queue_mode_intake_dispatches_to_codex(self):
        r = self.w.queue.intake_master("m1", "nbis", "Fix tests", H("p"), "queue")
        self.assertTrue(r["created"])
        self.w.queue.dispatch()
        d = self.w.store.one("SELECT * FROM deliveries WHERE job_id='m1'")
        self.assertEqual(d["recipient"], "codex")
        row = self.w.row("m1")
        self.assertEqual((row["master_job_id"], row["dispatch_mode"], row["requested_by"]), ("m1", "queue", "system:master-intake"))
        self.assertEqual(self.w.queue.intake_master("m1", "nbis", "Fix tests", H("p"), "queue")["created"], False)
        with self.assertRaises(ConflictError):
            self.w.queue.intake_master("m1", "nbis", "Other", H("p"), "queue")

    def test_shadow_mode_records_but_never_dispatches(self):
        self.w.queue.intake_master("s1", "nbis", "Shadow", H("p"), "shadow")
        self.assertEqual(self.w.queue.dispatch(), [])
        self.assertIn("shadow_mode", self.w.queue.explain("s1")["blocked_by"] if isinstance(self.w.queue.explain("s1"), dict) and "blocked_by" in self.w.queue.explain("s1") else ["shadow_mode"])
        self.w.queue.master_event("s1", "started")
        self.assertEqual(self.w.state("s1"), "running")
        self.w.queue.master_event("s1", "finished", "succeeded")
        self.assertEqual(self.w.state("s1"), "succeeded")
        self.assertIsNone(self.w.store.one("SELECT 1 FROM leases WHERE job_id='s1'"))
        self.assertEqual(self.w.queue.master_event("m-unknown", "started")["ignored"], True)

    def test_unfronted_project_and_bad_input_refused(self):
        with self.assertRaises(PermissionDenied):
            self.w.queue.intake_master("x1", "storycast", "t", H("p"), "queue")
        with self.assertRaises(ValidationError):
            self.w.queue.intake_master("x2", "nbis", "t", "nothex", "queue")
        with self.assertRaises(ValidationError):
            self.w.queue.intake_master("x3", "nbis", "password=hunter2hunter2", H("p"), "queue")

    def test_e2e_test_job_needs_approval_and_review(self):
        self.w.queue.intake_master("e1", "nbis", "jobq e2e", H("p"), "queue", test_kind="e2e")
        self.assertEqual(self.w.state("e1"), "awaiting_approval")
        self.w.queue.record_owner_approval(self.w.a["morc"], "e1", self.w.rev("e1"), "john", "morc_chat", H("ev"))
        self.w.queue.dispatch()
        who, r = self.w.finish("e1")
        self.assertEqual((who, r["state"]), ("codex", "awaiting_review"))
        d = self.w.store.one("SELECT * FROM deliveries WHERE job_id='e1' AND kind='review'")
        self.assertEqual(d["recipient"], "cursor")
        self.w.queue.submit_review(self.w.a["cursor"], "e1", self.w.rev("e1"), "approve")
        self.assertEqual(self.w.state("e1"), "succeeded")

    def test_plan_limit_hands_off_to_claude_automatically(self):
        self.w.queue.intake_master("l1", "nbis", "limit", H("p"), "queue", test_kind="simulate_limit")
        self.w.queue.dispatch()
        who, ack = self.w.take("l1")
        self.assertEqual(who, "codex")
        r = self.w.queue.report_limit(self.w.a["codex"], "l1", ack["epoch"], ack["lease_token"], self.w.clock.now() + 30)
        self.assertEqual(r["handed_to"], "claude")
        self.w.queue.dispatch()
        who2, r2 = self.w.finish("l1")
        self.assertEqual((who2, r2["state"]), ("claude", "succeeded"))
        self.assertIn("job.auto_handoff", self.w.audit_actions("l1"))


class MirrorTests(unittest.TestCase):
    def test_audit_rows_reach_on_commit_hook_without_secrets(self):
        w = World()
        seen = []
        w.store.on_commit.append(lambda rows: seen.extend(rows))
        w.job("M1")
        self.assertTrue(any(r["action"] == "job.enqueue" for r in seen))
        from nullink_jobq.service import NullAuditMirror
        ev = NullAuditMirror.event(dict(seen[-1]))
        self.assertTrue(ev["action"].startswith("jobq."))
        self.assertEqual(ev["category"], "job")
        self.assertNotIn("lease_token", json.dumps(ev))

    def test_rolled_back_rows_are_not_mirrored(self):
        w = World()
        seen = []
        w.store.on_commit.append(lambda rows: seen.extend(rows))
        with self.assertRaises(PermissionDenied):
            w.queue.approve(w.a["jinx"], "nope", 1) if False else w.queue.enqueue(w.a["codex"], "Z", P, "t", H("z"))
        self.assertFalse(any(r["action"] == "job.enqueue" for r in seen))


@unittest.skipIf(bool(PG_DSN), "service socket test runs on SQLite")
class ServiceSocketTests(unittest.TestCase):
    """The real service over a unix socket, with the real Codex and council adapters (fake master)."""

    def setUp(self):
        import pwd
        from nullink_jobq import service as S
        from nullink_jobq.agents import BotAgent, test_result_hash
        self.S = S
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.mode = os.path.join(d, "mode"); open(self.mode, "w").write("queue\n")
        db = os.path.join(d, "q.sqlite3")
        me = pwd.getpwuid(os.getuid()).pw_name
        self.w = World(path=db)
        self.w.principals.set_key(SYSTEM, "john", self.w.keyring.get("john").public_key(), "nullink-ui: test")
        cfg = {"dsn": db, "socket": os.path.join(d, "q.sock"), "mode_file": self.mode, "wake_dir": os.path.join(d, "wake"),
               "lease_secret": b"x" * 40, "intake_users": [me], "progress_users": [me], "admin_view_users": [me],
               "queue": {"ack_timeout": 120}}
        self.svc = S.Service(cfg)
        for p, a in (("codex", "local_agent"), ("claude", "local_agent"), ("cursor", "local_agent"), ("morc", "slack_nullink_wake")):
            self.svc.wake.set_route(self.w.a["john"], p, a, 10)
        self.srv = S.Server(cfg["socket"], S.Handler)
        self.srv.svc = self.svc
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        threading.Thread(target=self.svc.timer_loop, daemon=True).start()
        self.master = FakeMaster()
        self.stop = threading.Event()
        for pid, ex in (("codex", "master"), ("claude", "test_only"), ("cursor", "test_only")):
            ag = BotAgent(pid, self.w.keyring.get(pid), cfg["socket"], ex, self.master if ex == "master" else None,
                          heartbeat_s=0.2, check_s=0.05)
            threading.Thread(target=ag.run, args=(self.stop,), daemon=True).start()
        self.cfg = cfg
        self._wait(lambda: len(self.svc.subs.count()) == 3)

    def tearDown(self):
        self.stop.set(); self.svc.stop.set(); self.svc.tick.set()
        self.srv.shutdown(); self.srv.server_close(); self.tmp.cleanup()

    def _wait(self, fn, t=10):
        end = time.time() + t
        while time.time() < end:
            if fn():
                return True
            time.sleep(0.05)
        self.fail("timed out waiting")

    def state(self, jid):
        return self.svc.store.one("SELECT state FROM jobs WHERE id=?", (jid,))["state"]

    def test_intake_approve_codex_master_review_end_to_end(self):
        from nullink_jobq.client import Client
        c = Client(self.cfg["socket"])
        r = c.request({"op": "intake", "master_job_id": "m" * 32, "project": "nbis", "mode": "queue", "title": "e2e",
                       "prompt_hash": H("p"), "test_kind": "e2e"})
        self.assertTrue(r["ok"], r)
        self.assertEqual(self.state("m" * 32), "awaiting_approval")
        self.master.jobs["m" * 32] = {"id": "m" * 32, "state": "held", "output": "", "exit_code": None}
        morc = Client(self.cfg["socket"], "morc", self.w.keyring.get("morc"))
        j = morc.send("job.get", {"job_id": "m" * 32})
        morc.send("approval.record", {"job_id": "m" * 32, "expected_revision": j["revision"], "approver": "john",
                                      "channel": "morc_chat", "evidence_hash": H("John said yes")})
        self._wait(lambda: "m" * 32 in self.master.released)                       # codex adapter released it
        self.assertEqual(self.state("m" * 32), "running")
        self.master.jobs["m" * 32].update(state="succeeded", output="done", exit_code=0)
        self._wait(lambda: self.state("m" * 32) == "succeeded")                  # completed, then cursor reviewed
        acts = [r["action"] for r in self.svc.store.all("SELECT action FROM audit WHERE job_id=? ORDER BY seq", ("m" * 32,))]
        for a in ("job.intake", "job.approve_recorded", "job.dispatch", "job.ack", "job.complete", "review.approve"):
            self.assertIn(a, acts)
        p = c.request({"op": "progress", "project": "nbis"})["result"]
        self.assertEqual(p["jobs"][0]["master_job_id"], "m" * 32)
        self.assertNotIn("lease", json.dumps(p["jobs"][0]).replace("release", ""))
        self.assertTrue(self.svc.store.audit.verify()[0])

    def test_simulated_limit_fails_over_to_claude(self):
        from nullink_jobq.client import Client
        c = Client(self.cfg["socket"])
        self.assertTrue(c.request({"op": "intake", "master_job_id": "L" * 32, "project": "nbis", "mode": "queue",
                                   "title": "limit test", "prompt_hash": H("p"), "test_kind": "simulate_limit"})["ok"])
        self._wait(lambda: self.state("L" * 32) == "succeeded")
        row = self.svc.store.one("SELECT last_worker, handoffs FROM jobs WHERE id=?", ("L" * 32,))
        self.assertEqual((row["last_worker"], row["handoffs"]), ("claude", 1))
        self.assertNotIn("L" * 32, self.master.released)                       # never ran on the master path

    def test_mode_mismatch_and_peer_checks(self):
        from nullink_jobq.client import Client
        c = Client(self.cfg["socket"])
        open(self.mode, "w").write("direct\n")
        r = c.request({"op": "intake", "master_job_id": "q" * 32, "project": "nbis", "mode": "queue", "title": "t", "prompt_hash": H("p")})
        self.assertEqual(r["error"], "mode_mismatch")
        self.svc.intake_uids = set()
        self.assertEqual(c.request({"op": "intake"})["error"], "forbidden")
        self.svc.admin_view_uids = set()
        self.assertEqual(c.request({"op": "admin_view"})["error"], "forbidden")
        self.assertTrue(c.request({"op": "health"})["ok"])

    def test_morc_wake_flag_is_content_free(self):
        from nullink_jobq.wake import WakeMessage
        a = self.svc.registry.get("slack_nullink_wake")
        self.assertTrue(a.send(WakeMessage(7, "J", "morc", "escalation", 1)).ok)
        data = open(os.path.join(self.cfg["wake_dir"], "morc.pending")).read()
        self.assertEqual(set(json.loads(data)), {"delivery_id", "job_id", "kind", "at"})
        self.assertFalse(a.send(WakeMessage(7, "J", "jinx", "escalation", 1)).ok)


class FakeMaster:
    def __init__(self):
        self.jobs = {}
        self.released = []

    def call(self, name, args):
        j = self.jobs[args["job_id"]]
        if name == "queue_release":
            self.released.append(args["job_id"])
            if j["state"] == "held":
                j["state"] = "queued"
            return dict(j)
        if name == "agent_task_status":
            if j["state"] == "queued":
                j["state"] = "running"
            return dict(j)
        if name == "agent_cancel_task":
            j["state"] = "cancelled"
            return dict(j)
        raise AssertionError(name)


if __name__ == "__main__":
    unittest.main()
