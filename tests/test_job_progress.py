"""Live job progress view: evidence-based parsing, sanitization, the read-only sidecar and the
Nullink gate (owner session / per-project token scope; guests, unscoped tokens and portal refused)."""
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import job_progress as jp
import job_progress_service as svc
import server
from tests.test_auth import AuthBase, totp_code

SECRET = "sk-THIS-MUST-NEVER-LEAK-0123456789"
JOB = "a" * 32


def ev(**k):
    return json.dumps(k)


def cmd(iid, command, phase="completed", out="", code=0):
    item = {"id": iid, "type": "command_execution", "command": command, "status": phase}
    if phase == "completed":
        item.update({"aggregated_output": out, "exit_code": code})
    return ev(type="item." + phase, item=item)


def stream(*lines):
    return "\n".join(lines) + "\n"


RUN_OUT = stream(
    "NWIS-LOCK: ACQUIRED NBiS workspace lock: job " + JOB + " unit nwis-nbis-abc token 19 head 432dbc8",
    ev(type="thread.started", thread_id="0199a213-81c0-7800-8aa1-bbab2a035a53"),
    ev(type="turn.started"),
    ev(type="item.completed", item={"id": "item_0", "type": "reasoning", "text": "secret plan " + SECRET}),
    cmd("item_1", "/usr/bin/bash -lc 'cat settings.py | grep KEY'", out="KEY=" + SECRET),
    cmd("item_2", "/usr/bin/bash -lc 'python -m pytest -q tests/'", out="..F.\n=== 1 failed, 41 passed, 2 skipped in 3.20s ==="
        , code=1),
    cmd("item_3", "/usr/bin/bash -lc 'python manage.py test foundation'", out="Ran 12 tests in 0.5s\n\nOK\n"),
    ev(type="item.completed", item={"id": "item_4", "type": "agent_message", "text": "token " + SECRET}),
    cmd("item_5", "/usr/bin/bash -lc 'python3 tools/accessibility_validation.py --all'", phase="started"),
)


class ParsingTests(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(jp.parse_test_counts("== 3 passed, 1 failed in 1.0s =="), {"total": 4, "passed": 3, "failed": 1, "skipped": 0})
        self.assertEqual(jp.parse_test_counts("Ran 965 tests in 111.2s\n\nFAILED (failures=1, skipped=21)\n"),
                         {"total": 965, "passed": 943, "failed": 1, "skipped": 21})
        self.assertEqual(jp.parse_test_counts("Tests:       2 failed, 10 passed, 12 total"), {"total": 12, "passed": 10, "failed": 2, "skipped": 0})
        self.assertIsNone(jp.parse_test_counts("nothing to see"))

    def test_classify_is_labels_only(self):
        self.assertEqual(jp.classify("bash -lc 'git commit -m x'")[0], "commit")
        self.assertEqual(jp.classify("/usr/bin/bash -lc 'pytest -q'")[0], "test")
        self.assertEqual(jp.classify("/usr/bin/bash -lc 'git status --short'")[0], "git")
        self.assertEqual(jp.classify("/usr/bin/bash -lc 'rg TODO .'")[0], "read")
        for c in ("bash -lc 'echo " + SECRET + "'", "curl -H 'Authorization: " + SECRET + "'"):
            self.assertNotIn(SECRET, json.dumps(jp.classify(c)))

    def running(self):
        rec = jp.new_record(JOB, "nbis")
        now = 1_800_000_000.0
        jp.ingest(rec, {"state": "running", "created": now - 400, "updated": now - 30, "output": RUN_OUT,
                        "session": "0199a213-81c0-7800-8aa1-bbab2a035a53", "exit_code": None,
                        "prompt": "do " + SECRET}, now=now, audit={"submit": now - 400, "start": now - 390})
        return rec, now

    def test_running_job_stages_and_tests(self):
        rec, now = self.running()
        v = jp.public_view(rec, now=now)
        seen = [s["key"] for s in v["stages"] if s["observed_at"]]
        self.assertEqual(seen, ["queued", "started", "session", "working", "testing"])
        self.assertEqual(v["current_stage"], "testing")
        self.assertEqual(v["progress"], {"kind": "indeterminate"})  # never a made-up percentage
        self.assertEqual(v["lock_token"], 19)
        self.assertEqual(v["elapsed_s"], 390)
        self.assertEqual(v["queue_wait_s"], 10)
        t = v["tests"]
        self.assertEqual((t["runs"], t["runs_passed"], t["runs_failed"], t["runs_unknown"]), (3, 1, 1, 1))
        self.assertEqual((t["total"], t["passed"], t["failed"], t["skipped"]), (56, 53, 1, 2))
        self.assertEqual(v["activity"]["label"], "Running tests (validation script)")
        self.assertTrue(v["activity"]["running"])
        self.assertFalse(v["stale"])
        self.assertTrue(v["evidence_complete"])

    def test_nothing_raw_leaves(self):
        rec, now = self.running()
        blob = json.dumps(jp.public_view(rec, now=now))
        for bad in (SECRET, "settings.py", "pytest -q tests", "0199a213", "accessibility_validation", "KEY="):
            self.assertNotIn(bad, blob)
        # the persisted record is sanitized too (no output, prompt, commands or session)
        rblob = json.dumps(rec)
        for bad in (SECRET, "settings.py", "0199a213", "manage.py"):
            self.assertNotIn(bad, rblob)

    def test_incremental_window_does_not_double_count(self):
        rec, now = self.running()
        more = RUN_OUT[len(RUN_OUT) // 2:] + cmd("item_5", "/usr/bin/bash -lc 'python3 tools/accessibility_validation.py'", out="ok", code=0) + "\n" + \
            cmd("item_6", "/usr/bin/bash -lc 'git commit -m \"done\"'", out="[x 1 file]") + "\n"
        jp.ingest(rec, {"state": "running", "created": now - 400, "updated": now + 20, "output": more}, now=now + 25)
        v = jp.public_view(rec, now=now + 25)
        self.assertEqual(v["tests"]["runs"], 3)
        self.assertEqual(v["tests"]["runs_unknown"], 0)
        self.assertEqual(v["counts"]["commands"], 5)
        self.assertEqual(v["current_stage"], "committing")
        jp.ingest(rec, {"state": "succeeded", "created": now - 400, "updated": now + 60, "output": more, "exit_code": 0},
                  now=now + 61, audit={"start": now - 390, "end": now + 60})
        v = jp.public_view(rec, now=now + 3600)
        self.assertEqual(v["current_stage"], "finished")
        self.assertEqual(v["elapsed_s"], 450)
        self.assertEqual(v["progress"], {"kind": "complete"})
        self.assertFalse(v["stale"])

    def test_background_test_log_counted_once(self):
        rec = jp.new_record(JOB, "nbis")
        tail = "....\nRan 39 tests in 12.345s\n\nOK\n"
        out = stream(cmd("item_1", "/usr/bin/bash -lc 'tail -n 12 .tmp/run/postgres.log; git status --short'", out=tail),
                     cmd("item_2", "/usr/bin/bash -lc 'git diff --check; tail -n 12 .tmp/run/postgres.log'", out=tail),
                     cmd("item_3", "/usr/bin/bash -lc 'tail -n 5 .tmp/other.log'", out="Ran 4 tests in 1.0s\n\nFAILED (failures=1)\n"))
        jp.ingest(rec, {"state": "running", "created": 1, "updated": 2, "output": out}, now=3)
        t = jp.public_view(rec, now=3)["tests"]
        self.assertEqual((t["runs"], t["runs_passed"], t["runs_failed"], t["total"], t["passed"], t["failed"]), (2, 1, 1, 43, 42, 1))
        self.assertIn("testing", [s["key"] for s in jp.public_view(rec, now=3)["stages"] if s["observed_at"]])

    def test_stale_flag(self):
        rec, now = self.running()
        self.assertTrue(jp.public_view(rec, now=now + 3600)["stale"])

    def test_plan_fraction_only_from_agent_checklist(self):
        rec = jp.new_record(JOB, "nbis")
        out = stream(ev(type="item.started", item={"id": "t", "type": "todo_list", "items": [
            {"text": "a " + SECRET, "completed": True}, {"text": "b", "completed": False}, {"text": "c", "completed": False}]}))
        jp.ingest(rec, {"state": "running", "created": 1, "updated": 2, "output": out}, now=3)
        v = jp.public_view(rec, now=3)
        self.assertEqual(v["progress"], {"kind": "plan", "done": 1, "total": 3})
        self.assertNotIn(SECRET, json.dumps(v))

    def test_late_join_is_flagged(self):
        rec = jp.new_record(JOB, "nbis")
        out = ("x" * 33000) + "\n" + cmd("item_9", "ls")
        jp.ingest(rec, {"state": "running", "created": 1, "updated": 2, "output": out}, now=3)
        self.assertFalse(jp.public_view(rec, now=3)["evidence_complete"])

    def test_busy_lock_is_reported(self):
        rec = jp.new_record(JOB, "nbis")
        jp.ingest(rec, {"state": "failed", "created": 1, "updated": 2, "exit_code": 75,
                        "output": "NWIS FAIL-CLOSED: workspace busy: NBiS workspace lock is held by another writer (job x); not started\n"}, now=3)
        self.assertIn("busy", jp.public_view(rec, now=3)["blocked"])


class FakeWorker:
    """Answers like nullink-master-worker; records every tool name it was asked for."""
    def __init__(self):
        self.asked = []
        now = time.time()
        self.jobs = {
            JOB: {"id": JOB, "project": "nbis", "state": "running", "created": now - 100, "updated": now - 5,
                  "output": RUN_OUT, "session": "0199a213-81c0-7800-8aa1-bbab2a035a53", "exit_code": None, "parent": None},
            "b" * 32: {"id": "b" * 32, "project": "nullink", "state": "succeeded", "created": now - 900, "updated": now - 800,
                       "output": "other project " + SECRET, "session": None, "exit_code": 0, "parent": None},
        }
        self.audit = [{"id": 4, "at": now - 95, "action": "start", "job": JOB}, {"id": 3, "at": now - 100, "action": "submit", "job": JOB},
                      {"id": 2, "at": now - 800, "action": "succeeded", "job": "b" * 32}, {"id": 1, "at": now - 900, "action": "submit", "job": "b" * 32}]

    def __call__(self, name, args):
        self.asked.append(name)
        if name == "master_audit":
            return self.audit
        if name == "agent_task_status":
            return dict(self.jobs[args["job_id"]])
        raise AssertionError("unexpected tool " + name)


class SidecarTests(unittest.TestCase):
    def test_read_only_tools_enforced(self):
        for bad in ("agent_start_task", "agent_cancel_task", "agent_reply", "agent_list_tasks"):
            with self.assertRaises(ValueError):
                svc.worker_call(bad, {}, "/nonexistent.sock")

    def test_feed_exports_only_allowed_projects_and_sanitizes(self):
        w = FakeWorker()
        with tempfile.TemporaryDirectory() as d:
            f = svc.Feed(["nbis"], "/unused", state_file=Path(d) / "p.json", call=w)
            f.poll()
            self.assertEqual(set(w.asked), {"master_audit", "agent_task_status"})
            v = f.view("nbis")
            self.assertIsNone(f.view("nullink"))
            self.assertEqual(len(v["active"]), 1)
            self.assertEqual(v["active"][0]["state"], "running")
            self.assertTrue(v["feed"]["ok"])
            blob = json.dumps(v) + (Path(d) / "p.json").read_text()
            self.assertNotIn(SECRET, blob)
            self.assertNotIn("b" * 32, json.dumps(v))  # other project's job is not exported
            self.assertNotIn("other project", blob)
            # restart keeps evidence
            f2 = svc.Feed(["nbis"], "/unused", state_file=Path(d) / "p.json", call=w)
            self.assertEqual(f2.view("nbis")["active"][0]["lock_token"], 19)

    def test_feed_error_keeps_last_summary_and_flags_it(self):
        w = FakeWorker()
        f = svc.Feed(["nbis"], "/unused", call=w)
        f.poll()
        f._call = lambda n, a: (_ for _ in ()).throw(OSError("down"))
        f.poll()
        v = f.view("nbis")
        self.assertFalse(v["feed"]["ok"])
        self.assertEqual(len(v["active"]), 1)

    def test_http_over_unix_socket(self):
        w = FakeWorker()
        f = svc.Feed(["nbis"], "/unused", call=w)
        f.poll()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.sock")
            srv = svc.make_server(f, path)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                import job_progress_gate as gate
                with patch.dict(os.environ, {"JOB_PROGRESS_SOCKET": path}):
                    st, body = gate.fetch("nbis")
                    self.assertEqual(st, 200)
                    self.assertEqual(body["project"], "nbis")
                    self.assertEqual(gate.fetch("nullink")[0], 404)
                s = socket.socket(socket.AF_UNIX); s.connect(path)
                s.sendall(b"POST /v1/projects/nbis/jobs HTTP/1.0\r\n\r\n")
                self.assertIn(b" 405 ", s.recv(200)); s.close()
            finally:
                srv.shutdown(); srv.server_close()


class GateTests(AuthBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        w = FakeWorker()
        cls.feed = svc.Feed(["nbis"], "/unused", call=w)
        cls.feed.poll()
        cls.sock_dir = tempfile.TemporaryDirectory()
        cls.sock = os.path.join(cls.sock_dir.name, "p.sock")
        cls.side = svc.make_server(cls.feed, cls.sock)
        threading.Thread(target=cls.side.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.side.shutdown(); cls.side.server_close(); cls.sock_dir.cleanup()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        self.enable_totp()
        self.env = patch.dict(os.environ, {"JOB_PROGRESS_SOCKET": self.sock})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_owner_session_sees_view_and_page(self):
        st, _, cookie = self.login(totp_code())
        st, _, js, _ = self.req("/api/progress/nbis", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(js["active"][0]["short_id"], JOB[:8])
        self.assertNotIn(SECRET, json.dumps(js))
        st, hdrs, _, data = self.req("/progress/nbis", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertIn(b"job-progress.js", data)
        self.assertIn("frame-ancestors 'none'", dict(hdrs).get("Content-Security-Policy", ""))
        self.assertEqual(self.req("/job-progress.js", cookie=cookie)[0], 200)
        self.assertEqual(self.req("/api/progress/nullink", cookie=cookie)[0], 404)

    def test_anonymous_refused(self):
        self.assertEqual(self.req("/api/progress/nbis")[0], 401)
        st, hdrs, _, _ = self.req("/progress/nbis")
        self.assertEqual(st, 302)
        self.assertEqual(dict(hdrs)["Location"], "/")

    def test_tokens_need_the_project_scope(self):
        recs = {"good": {"id": "t1", "name": "bot", "scopes": ["progress:read:nbis"], "sessions": []},
                "other": {"id": "t2", "name": "bot", "scopes": ["progress:read:storycast", "audit:read"], "sessions": []}}
        with patch.object(server, "lookup_bearer_token", lambda t: recs.get(t)):
            self.assertEqual(self.req("/api/progress/nbis", headers={"Authorization": "Bearer good"})[0], 200)
            st, _, js, _ = self.req("/api/progress/nbis", headers={"Authorization": "Bearer other"})
            self.assertEqual((st, js.get("missing_scopes")), (403, ["progress:read:nbis"]))
            self.assertEqual(self.req("/api/progress/nbis", headers={"Authorization": "Bearer nope"})[0], 401)
            self.assertEqual(self.req("/progress/nbis", headers={"Authorization": "Bearer good"})[0], 403)
            self.assertEqual(self.req("/api/progress/nbis", "POST", body={}, headers={"Authorization": "Bearer good"})[0] in (403, 404, 405), True)

    def test_guest_refused(self):
        st, _, cookie = self.login(totp_code())
        sid = None
        with patch.object(server, "get_session", lambda tok, touch=False: {"id": "g", "method": "guest", "scope": "read"} if tok else None):
            st, _, js, _ = self.req("/api/progress/nbis", cookie=cookie)
        self.assertEqual(st, 403)

    def test_portal_host_never_routes(self):
        st, _, cookie = self.login(totp_code())
        self.assertEqual(self.req("/api/progress/nbis", cookie=cookie, host="nullverse.cloud")[0], 404)
        self.assertEqual(self.req("/progress/nbis", cookie=cookie, host="nullverse.cloud")[0], 404)

    def test_sidecar_down_is_503(self):
        st, _, cookie = self.login(totp_code())
        with patch.dict(os.environ, {"JOB_PROGRESS_SOCKET": "/nonexistent/p.sock"}):
            self.assertEqual(self.req("/api/progress/nbis", cookie=cookie)[0], 503)


class StaticUiTests(unittest.TestCase):
    def test_refresh_30s_and_visible_scrollbar(self):
        js = (server.STATIC / "job-progress.js").read_text()
        css = (server.STATIC / "job-progress.css").read_text()
        self.assertIn("REFRESH_MS = 30000", js)
        self.assertNotIn("innerHTML", js)  # text only, no HTML injection
        self.assertIn("overflow-x:scroll", css)
        self.assertIn("::-webkit-scrollbar", css)
        self.assertIn("scrollbar-width:auto", css)
        html = (server.STATIC / "job-progress.html").read_text()
        self.assertIn('id="hslider"', html)  # phones hide real scrollbars: a grabbable slider is synced to the table
        self.assertIn("syncSlider", js)
        self.assertIn("::-webkit-slider-thumb", css)

    def test_page_loads_its_script(self):
        html = (server.STATIC / "job-progress.html").read_text()
        self.assertIn('<script src="/job-progress.js"></script>', html)
        self.assertNotIn("<\\/", html)  # an escaped close tag swallows the rest of the page

    def test_units_are_least_privilege(self):
        base = Path(server.BASE) / "deploy"
        u = (base / "nullink-job-progress.service").read_text()
        s = (base / "nullink-job-progress.socket").read_text()
        for need in ("User=nullink-codex", "PrivateNetwork=yes", "NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=\n"):
            self.assertIn(need, u)
        self.assertNotIn("ReadWritePaths", u)
        self.assertIn("SocketGroup=nullink", s)
        self.assertIn("SocketMode=0660", s)


if __name__ == "__main__":
    unittest.main()
