"""Nullink job queue integration: master worker gate, the owner-only approvals UI, progress overlay, units."""
import base64
import json
import os
import pwd
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import job_progress
import job_progress_service as svc
import jobq_gate
import server
from master_worker import Worker
from nullink_jobq import keys as K
from nullink_jobq.identity import verify_envelope
from tests.test_auth import AuthBase, totp_code

ORIGIN = "https://nullink.nullverse.cloud"


class MasterGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        fake = self.root / "codex"
        fake.write_text("#!/usr/bin/env python3\nimport sys;sys.stdin.read();print('{}')\n")
        fake.chmod(0o700)
        self.mode = self.root / "mode"
        self.config = {"state_dir": str(self.root / "state"), "projects": {"nbis": str(self.root), "other": str(self.root)},
                       "codex_bin": str(fake), "timeout_seconds": 2, "max_output_bytes": 65536,
                       "queue_gate": {"projects": ["nbis"], "mode_file": str(self.mode), "socket": str(self.root / "none.sock")}}
        self.w = Worker(self.config)
        self.calls = []

    def tearDown(self):
        self.w.close()
        self.tmp.cleanup()

    def submit(self, key, project="nbis", answer=None):
        def qc(obj, timeout=3.0):
            self.calls.append(obj)
            return answer if answer is not None else {"ok": True}
        with patch.object(self.w, "queue_call", qc):
            return self.w.call("agent_start_task", {"project": project, "prompt": "hello", "request_key": key})

    def actions(self, jid):
        return [r["action"] for r in self.w.db.execute("SELECT action FROM audit WHERE job=? ORDER BY id", (jid,))]

    def test_direct_mode_never_calls_the_queue(self):
        self.mode.write_text("direct\n")
        j = self.submit("k1")
        self.assertEqual((j["state"], self.calls), ("queued", []))

    def test_missing_or_garbage_mode_file_is_direct(self):
        self.assertEqual(self.w.gate_mode("nbis"), "direct")
        self.mode.write_text("QUEUE please")
        self.assertEqual(self.w.gate_mode("nbis"), "direct")
        self.mode.write_text("queue")
        self.assertEqual(self.w.gate_mode("other"), "direct")

    def test_queue_mode_holds_and_sends_only_hashes(self):
        self.mode.write_text("queue\n")
        j = self.submit("jobq-test-e2e-1")
        self.assertEqual(j["state"], "held")
        c = self.calls[0]
        self.assertEqual((c["op"], c["mode"], c["test_kind"], c["master_job_id"]), ("intake", "queue", "e2e", j["id"]))
        self.assertNotIn("hello", json.dumps(c).replace(c["title"], ""))
        self.assertEqual(len(c["prompt_hash"]), 64)
        self.assertEqual(self.actions(j["id"]), ["submit", "queue_hold"])

    def test_queue_down_falls_back_to_direct(self):
        self.mode.write_text("queue\n")
        j = self.submit("k2", answer={"ok": False, "error": "queue_unreachable"})
        self.assertEqual(j["state"], "queued")
        self.assertIn("queue_intake_failed_direct", self.actions(j["id"]))

    def test_lead_submission_fails_closed_when_intake_fails(self):
        self.mode.write_text("queue\n")
        self.w.config["jobq_user"] = pwd.getpwuid(os.getuid()).pw_name
        args = {"project": "nbis", "prompt": "hello", "request_key": "lead-1", "submitted_by": "jinx", "runner": "codex"}
        with patch.object(self.w, "queue_call", lambda obj, timeout=3.0: {"ok": False, "error": "queue_unreachable"}):
            with self.assertRaisesRegex(ValueError, "queue intake failed"):
                self.w.call("jobq_lead_submit", args, peer_uid=os.getuid())
        self.assertEqual(self.w.call("agent_list_tasks", {}), [])
        last = self.w.call("master_audit", {})[0]
        self.assertEqual((last["action"], last["job"]), ("queue_intake_failed_refused", ""))
        with patch.object(self.w, "queue_call", lambda obj, timeout=3.0: {"ok": True}):   # same key can be retried
            self.assertEqual(self.w.call("jobq_lead_submit", args, peer_uid=os.getuid())["state"], "held")

    def test_shadow_mode_dispatches_as_before(self):
        self.mode.write_text("shadow\n")
        j = self.submit("k3")
        self.assertEqual(j["state"], "queued")
        self.assertEqual(self.calls[0]["mode"], "shadow")

    def test_only_own_uid_can_release(self):
        self.mode.write_text("queue\n")
        j = self.submit("k4")
        for uid in (None, os.getuid() + 1):
            with self.assertRaises(ValueError):
                self.w.call("queue_release", {"job_id": j["id"]}, peer_uid=uid)
        r = self.w.call("queue_release", {"job_id": j["id"]}, peer_uid=os.getuid())
        self.assertEqual(r["state"], "queued")

    def test_release_all_and_cancel_held(self):
        self.mode.write_text("queue\n")
        a, b = self.submit("k5"), self.submit("k6")
        self.assertEqual(self.w.call("agent_cancel_task", {"job_id": b["id"]})["state"], "cancelled")
        self.w.call("queue_release_all", {}, peer_uid=os.getuid())
        self.assertEqual(self.w.call("agent_task_status", {"job_id": a["id"]})["state"], "queued")
        self.assertEqual(self.w.call("agent_task_status", {"job_id": b["id"]})["state"], "cancelled")


class FakeQueue(socketserver.StreamRequestHandler):
    def handle(self):
        req = json.loads(self.rfile.readline())
        self.server.seen.append(req)
        if req.get("op") == "admin_view":
            out = {"ok": True, "result": {"awaiting_approval": [{"id": "J1", "revision": 3}], "recent": [], "approvals": []}}
        elif req.get("op") == "event":
            out = {"ok": True, "result": {"state": "ready"}}
        elif req.get("op") == "progress":
            out = {"ok": True, "result": {"jobs": [{"master_job_id": "a" * 32, "state": "running", "worker": "codex",
                                                     "attempt": "1/3", "handoffs": 0, "lease_token": "SECRET", "mode": "queue"}]}}
        else:
            out = {"ok": False, "error": "bad_op"}
        self.wfile.write((json.dumps(out) + "\n").encode())


class ApprovalsGateTests(AuthBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.d = tempfile.TemporaryDirectory()
        cls.sock = os.path.join(cls.d.name, "q.sock")
        cls.q = socketserver.ThreadingUnixStreamServer(cls.sock, FakeQueue)
        cls.q.seen = []
        threading.Thread(target=cls.q.serve_forever, daemon=True).start()
        cls.key = K.generate()
        cls.keyfile = K.save_private(cls.key, os.path.join(cls.d.name, "john.key"))

    @classmethod
    def tearDownClass(cls):
        cls.q.shutdown(); cls.q.server_close(); cls.d.cleanup()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        self.enable_totp()
        self.env = patch.dict(os.environ, {"JOBQ_SOCKET": self.sock, "JOBQ_APPROVER_KEY": self.keyfile})
        self.env.start()
        self.q.seen.clear()

    def tearDown(self):
        self.env.stop()

    def owner(self):
        return self.login(totp_code())[2]

    def test_owner_sees_page_and_admin_view(self):
        c = self.owner()
        st, _, js, _ = self.req("/api/jobq/admin", cookie=c)
        self.assertEqual((st, js["awaiting_approval"][0]["id"]), (200, "J1"))
        st, _, _, data = self.req("/jobs/approvals", cookie=c)
        self.assertEqual(st, 200)
        self.assertIn(b"jobq-approvals.js", data)

    def test_owner_approve_is_signed_by_johns_key(self):
        c = self.owner()
        st, _, js, _ = self.req("/api/jobq/approve", "POST", {"job_id": "J1", "revision": 3}, cookie=c, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        env = self.q.seen[-1]["envelope"]
        self.assertEqual((env["sender"], env["type"], env["payload"]["job_id"]), ("john", "job.approve", "J1"))
        self.assertTrue(verify_envelope(K.public_b64(self.key), env))

    def test_review_verdicts(self):
        c = self.owner()
        st, _, _, _ = self.req("/api/jobq/review", "POST", {"job_id": "J1", "revision": 3, "verdict": "approve"}, cookie=c, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200)
        st, _, _, _ = self.req("/api/jobq/review", "POST", {"job_id": "J1", "revision": 3, "verdict": "lgtm"}, cookie=c, headers={"Origin": ORIGIN})
        self.assertEqual(st, 400)

    def test_cross_site_or_missing_origin_refused(self):
        c = self.owner()
        for h in ({}, {"Origin": "https://evil.example"}):
            st, _, _, _ = self.req("/api/jobq/approve", "POST", {"job_id": "J1", "revision": 3}, cookie=c, headers=h)
            self.assertEqual(st, 403)
        self.assertEqual(self.q.seen, [])

    def test_anonymous_bearer_guest_and_portal_refused(self):
        self.assertIn(self.req("/api/jobq/admin")[0], (401, 403))
        self.assertEqual(self.req("/api/jobq/approve", "POST", {"job_id": "J1", "revision": 3}, headers={"Origin": ORIGIN, "Authorization": "Bearer x"})[0], 403)
        c = self.owner()
        with patch.object(server, "get_session", lambda tok, touch=False: {"id": "g", "method": "guest", "scope": "read"} if tok else None):
            self.assertEqual(self.req("/api/jobq/approve", "POST", {"job_id": "J1", "revision": 3}, cookie=c, headers={"Origin": ORIGIN})[0], 403)
        self.assertEqual(self.req("/api/jobq/admin", cookie=c, host="nullverse.cloud")[0], 404)
        self.assertEqual(self.q.seen, [])

    def test_missing_key_or_queue_is_503(self):
        c = self.owner()
        with patch.dict(os.environ, {"JOBQ_APPROVER_KEY": "/nonexistent/key"}):
            self.assertEqual(self.req("/api/jobq/approve", "POST", {"job_id": "J1", "revision": 3}, cookie=c, headers={"Origin": ORIGIN})[0], 503)
        with patch.dict(os.environ, {"JOBQ_SOCKET": "/nonexistent/sock"}):
            self.assertEqual(self.req("/api/jobq/admin", cookie=c)[0], 503)

    def test_progress_overlay_whitelists_fields(self):
        feed = svc.Feed(["nbis"], "/unused", call=lambda n, a: [] if n == "master_audit" else {}, jobq_socket=self.sock)
        feed.records = {"a" * 32: {"state": "running"}}
        feed.queue_overlay()
        q = feed.records["a" * 32]["queue"]
        pub = job_progress.public_queue(q)
        self.assertEqual((pub["state"], pub["worker"], pub["attempt"]), ("running", "codex", "1/3"))
        self.assertNotIn("SECRET", json.dumps(pub))
        self.assertIsNone(job_progress.public_queue({"state": "evil"}))


class DeployFilesTests(unittest.TestCase):
    base = Path(server.BASE) / "deploy" / "jobq"

    def test_service_is_hardened_and_holds_no_bot_keys(self):
        u = (self.base / "nullink-jobq.service").read_text()
        for need in ("User=nullink-jobq", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
                     "CapabilityBoundingSet=\n", "IPAddressDeny=any", "LoadCredential=lease-secret"):
            self.assertIn(need, u)
        self.assertNotIn(".key", u)
        s = (self.base / "nullink-jobq.socket").read_text()
        self.assertIn("SocketMode=0660", s)
        self.assertIn("SocketGroup=nullink-jobq-clients", s)

    def test_codex_adapter_has_no_network(self):
        u = (self.base / "nullink-jobq-codex.service").read_text()
        self.assertIn("User=nullink-codex", u)
        self.assertIn("PrivateNetwork=yes", u)

    def test_mode_switch_defaults_to_direct(self):
        s = (Path(server.BASE) / "scripts" / "nullink-jobq-mode").read_text()
        self.assertIn("queue_release_all", s)
        self.assertIn("direct", s)

    def test_approvals_page_text_only_with_visible_scrollbars(self):
        js = (server.STATIC / "jobq-approvals.js").read_text()
        html = (server.STATIC / "jobq-approvals.html").read_text()
        self.assertNotIn("innerHTML", js)
        self.assertIn("overflow-x:scroll", html)
        self.assertIn("::-webkit-scrollbar", html)


if __name__ == "__main__":
    unittest.main()
