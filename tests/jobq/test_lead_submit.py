"""co_lead role and lead submission intake (2026-12-15: Morc co-lead beside Jinx; leads submit to Codex/Cursor)."""
import json
import os
import pwd
import socketserver
import tempfile
import threading
import time
from unittest.mock import patch

import master_worker
from nullink_jobq import service as S
from nullink_jobq.agents import Client
from tests.jobq.helpers import *   # noqa
from nullink_jobq.errors import PermissionDenied


class LeadSubmitTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        j = self.w.a["john"]
        cur = self.w.roles.current(P, "project", "", "supervisor")
        self.w.roles.revoke(j, P, "project", "", "supervisor", cur["version"], "test")
        self.w.roles.bind(j, P, "project", "", "co_lead", "morc", 0, "test")

    def test_co_lead_can_enqueue(self):
        r = self.w.job("m1", actor="morc")
        self.assertTrue(r["created"])
        self.assertTrue(self.w.job("j1", actor="jinx")["created"])

    def test_non_leads_cannot_enqueue(self):
        for who in ("codex", "cursor", "claude", "sentinel", "gemini"):
            with self.assertRaises(PermissionDenied):
                self.w.job("x-" + who, actor=who)

    def test_intake_records_lead_submitter(self):
        r = self.w.queue.intake_master("a" * 32, P, "t", H("p"), "queue", "", "lead-submit", "morc", "codex")
        row = self.w.row(r["job_id"])
        self.assertEqual(row["requested_by"], "morc")
        self.assertEqual(row["module"], "")

    def test_intake_refuses_non_lead_submitter(self):
        with self.assertRaises(PermissionDenied):
            self.w.queue.intake_master("b" * 32, P, "t", H("p"), "queue", "", "lead-submit", "cursor", "codex")

    def test_cursor_runner_routes_to_module_worker(self):
        j = self.w.a["john"]
        self.w.roles.bind(j, P, "module", "cursor", "worker", "cursor", 0, "test")
        r = self.w.queue.intake_master("c" * 32, P, "t", H("p"), "queue", "", "lead-submit", "jinx", "cursor")
        row = self.w.row(r["job_id"])
        self.assertEqual((row["module"], row["assigned_worker"], row["requested_by"]), ("cursor", "cursor", "jinx"))
        self.w.queue.dispatch()
        d = self.w.store.one("SELECT recipient FROM deliveries WHERE job_id=? AND kind='dispatch'", (r["job_id"],))
        self.assertEqual(d["recipient"], "cursor")

    def test_plain_intake_unchanged(self):
        r = self.w.queue.intake_master("d" * 32, P, "t", H("p"), "queue")
        self.assertEqual(self.w.row(r["job_id"])["requested_by"], "system:master-intake")


class LeadSubmitSocketTests(unittest.TestCase):
    """The real queue service and the real master worker, each on its own socket, calling each other."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        path = lambda n: os.path.join(d, n)
        me = pwd.getpwuid(os.getuid()).pw_name
        with open(path("mode"), "w") as f:
            f.write("queue\n")
        with open(path("submit.json"), "w") as f:
            json.dump({"enabled": True, "master_socket": path("m.sock")}, f)
        self.w = World(path=path("q.sqlite3"))
        self.addCleanup(self.w.store.close)
        self.svc = S.Service({"dsn": path("q.sqlite3"), "mode_file": path("mode"), "wake_dir": path("wake"),
                              "submit_config": path("submit.json"), "lease_secret": b"x" * 40, "intake_users": [me]})
        self.addCleanup(self.svc.store.close)
        self.master = master_worker.Worker({
            "state_dir": path("state"), "projects": {P: d}, "codex_bin": "/bin/false", "jobq_user": me,
            "queue_gate": {"projects": [P], "mode_file": path("mode"), "socket": path("q.sock")}})
        self.addCleanup(self.master.close)
        self._serve(S.Server(path("q.sock"), S.Handler), svc=self.svc)
        self._serve(socketserver.ThreadingUnixStreamServer(path("m.sock"), master_worker.Handler), worker=self.master)
        self.client = Client(path("q.sock"), "jinx", self.w.keyring.get("jinx"))

    def _serve(self, srv, **attrs):
        for k, v in attrs.items():
            setattr(srv, k, v)
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def request(self, key="r1"):
        return {"op": "submit", "prompt": "do it", "envelope": self.client.envelope(
            "job.submit", {"project": P, "worker": "codex", "prompt_hash": H("do it"), "request_key": key})}

    def test_intake_callback_completes_during_submit(self):
        req = self.request()
        t0 = time.monotonic()
        r = self.client.request(req)
        self.assertLess(time.monotonic() - t0, 2.5)      # the master gives up on the queue after 3 s
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["result"]["master_state"], r["result"]["requested_by"]), ("held", "jinx"))
        self.assertIsNotNone(r["result"]["queue_state"])
        again = self.client.request(req)
        self.assertEqual((again["duplicate"], again["result"]["job_id"]), (True, r["result"]["job_id"]))
        self.assertEqual(len(self.master.call("agent_list_tasks", {})), 1)
        self.assertEqual(self.master.get(r["result"]["job_id"])["state"], "held")
        self.assertEqual([x["id"] for x in self.w.store.all("SELECT id FROM jobs")], [r["result"]["job_id"]])

    def test_core_is_free_and_submission_guarded_while_master_is_busy(self):
        entered, release, out = threading.Event(), threading.Event(), []
        real = self.svc._master_call

        def slow(name, args, timeout=20.0):
            entered.set()
            release.wait(5)
            return real(name, args, timeout)
        req, other = self.request(), self.request("r2")
        with patch.object(self.svc, "_master_call", slow):
            t = threading.Thread(target=lambda: out.append(self.svc.lead_submit(req)))
            t.start()
            try:
                self.assertTrue(entered.wait(5))
                self.assertTrue(self.svc.core.acquire(timeout=1))
                self.svc.core.release()
                self.assertEqual(self.client.request(req)["error"], "in_progress")
            finally:
                release.set()
                t.join(5)
        self.assertTrue(out[0]["ok"])
        self.assertEqual(self.svc.submitting, {})
        self.assertTrue(self.client.request(req)["duplicate"])
        self.assertTrue(self.client.request(other)["ok"])

    def test_failed_master_call_releases_the_guard(self):
        req = self.request()
        with patch.object(self.svc, "_master_call", side_effect=ConnectionRefusedError):
            self.assertEqual(self.client.request(req)["error"], "master_unreachable")
        self.assertEqual(self.svc.submitting, {})
        self.assertTrue(self.client.request(req)["ok"])

    def test_status_does_not_hold_core_during_master_call(self):
        jid = self.client.request(self.request())["result"]["job_id"]
        free = []

        def call(name, args, timeout=20.0):
            def probe():
                got = self.svc.core.acquire(timeout=1)
                free.append(got)
                if got:
                    self.svc.core.release()
            t = threading.Thread(target=probe)
            t.start()
            t.join()
            return {"id": jid, "project": P, "state": "held"}
        with patch.object(self.svc, "_master_call", call):
            r = self.client.request({"op": "job_status", "envelope": self.client.envelope("job.status", {"job_id": jid})})
        self.assertEqual((r["result"]["master"]["state"], free), ("held", [True]))

    def submit_as(self, who, prompt="do it", worker="codex"):
        c = Client(self.client.path, who, self.w.keyring.get(who))
        return c.request({"op": "submit", "prompt": prompt, "envelope": c.envelope(
            "job.submit", {"project": P, "worker": worker, "prompt_hash": H("do it"), "request_key": "k"})})

    def status(self, jid, who="jinx"):
        c = Client(self.client.path, who, self.w.keyring.get(who))
        return c.request({"op": "job_status", "envelope": c.envelope("job.status", {"job_id": jid})})

    def test_refused_submissions_create_nothing(self):
        for kw, code in (({"who": "codex"}, "not_lead"), ({"who": "gemini"}, "not_lead"),
                         ({"who": "jinx", "prompt": "do something else"}, "prompt_mismatch"),
                         ({"who": "jinx", "worker": "cursor"}, "worker_disabled")):
            r = self.submit_as(**kw)
            self.assertEqual((r["ok"], r["error"]), (False, code))
        self.assertEqual(self.master.call("agent_list_tasks", {}), [])
        self.assertEqual(self.w.store.all("SELECT id FROM jobs"), [])

    def finished(self, jid, project, output):
        self.master.db.execute("INSERT INTO jobs(id,project,prompt,state,created,updated,output,request_key) VALUES(?,?,?,?,1,1,?,?)",
                               (jid, project, "p", "succeeded", output, jid))
        self.master.db.commit()

    def test_status_returns_output_of_own_project_to_leads_only(self):
        self.finished("a" * 32, P, "fine")                  # a direct-mode job: the queue has no row for it
        r = self.status("a" * 32)
        self.assertEqual((r["result"]["queue"], r["result"]["master"]["output_tail"]), (None, "fine"))
        self.assertEqual(self.status("a" * 32, "codex")["error"], "not_lead")
        self.assertEqual(self.status("f" * 32)["result"], {"job_id": "f" * 32, "queue": None, "master": None})

    def test_status_refuses_jobs_of_another_project(self):
        self.finished("b" * 32, "other", "SECRET OUTPUT")
        self.finished("c" * 32, "other", "SECRET OUTPUT")
        self.w.job("b" * 32)                                 # an nbis queue job named after the other master job
        self.w.job("q1")
        self.w.store.conn.execute("UPDATE jobs SET project='other' WHERE id='q1'")
        for intake in ((P,), (P, "other")):                  # not fronted, then fronted but not led by jinx
            self.svc.qcfg.intake_projects = intake
            for jid in ("b" * 32, "c" * 32, "q1"):
                r = self.status(jid)
                self.assertEqual((r["ok"], r["error"]), (False, "not_lead"))
                self.assertNotIn("SECRET", json.dumps(r))
        self.assertEqual(self.w.audit_actions().count("job.status_denied"), 6)

    def test_lead_of_another_fronted_project_reads_only_that_project(self):
        self.svc.qcfg.intake_projects = (P, "other")
        self.w.roles.bind(self.w.a["john"], "other", "project", "", "project_lead", "gemini", 0, "test")
        self.finished("a" * 32, P, "nbis output")
        self.finished("b" * 32, "other", "other output")
        self.assertEqual(self.status("b" * 32, "gemini")["result"]["master"]["output_tail"], "other output")
        self.assertEqual(self.status("a" * 32, "gemini")["error"], "not_lead")
