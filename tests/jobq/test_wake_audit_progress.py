import json
import os
import sqlite3
import tempfile
import threading
import unittest

from .helpers import *
from nullink_jobq import progress


class WakeTests(unittest.TestCase):
    def setUp(self):
        self.w = World(cfg=Config(project_max_running=5))

    def test_catalog_marks_chatgpt_event_triggers_honestly(self):
        d = self.w.registry.describe()
        self.assertEqual(d["chatgpt_event_task_direct"]["verification"], UNSUPPORTED)
        self.assertEqual(d["chatgpt_event_task_via_slack"]["verification"], UNVERIFIED)
        self.assertEqual(d["chatgpt_mcp_connector_pull"]["verification"], UNVERIFIED)
        self.assertEqual(d["slack_marker"]["verification"], VERIFIED)
        self.assertIn(d["slack_router_chatgpt_bridge"]["verification"], (PARTIAL,))
        for name, e in d.items():
            self.assertTrue(e["evidence"], name)

    def test_wake_message_is_content_free(self):
        w = self.w
        got = []
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: got.append(m) or "ok"))
        w.wake.set_route(w.a["john"], "codex", "slack_marker", 1)
        w.job("A", title="secret-ish internal title", spec_ref="branch:feature/private")
        w.queue.dispatch(); w.wake.flush()
        self.assertEqual(len(got), 1)
        blob = json.dumps(got[0].__dict__)
        self.assertNotIn("title", blob); self.assertNotIn("private", blob); self.assertNotIn("internal", blob)
        self.assertEqual(set(got[0].__dict__), {"delivery_id", "job_id", "recipient", "kind", "epoch"})

    def test_unverified_adapter_is_skipped_unless_route_opts_in_and_unsupported_never_used(self):
        w = self.w
        calls = []
        w.registry.register(CallbackAdapter("chatgpt_event_task_via_slack", UNVERIFIED, "t", lambda m: calls.append("via_slack") or "ok"))
        w.registry.register(CallbackAdapter("chatgpt_event_task_direct", UNSUPPORTED, "t", lambda m: calls.append("direct") or "ok"))
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: calls.append("marker") or "ok"))
        w.wake.set_route(w.a["john"], "codex", "chatgpt_event_task_direct", 1)
        w.wake.set_route(w.a["john"], "codex", "chatgpt_event_task_via_slack", 2)
        w.wake.set_route(w.a["john"], "codex", "slack_marker", 3)
        w.job("A"); w.queue.dispatch(); w.wake.flush()
        self.assertEqual(calls, ["marker"])                         # unverified + unsupported skipped by default
        with self.assertRaises(ValidationError):
            w.wake.set_route(w.a["john"], "codex", "chatgpt_event_task_direct", 1, allow_unverified=True)
        w.wake.set_route(w.a["john"], "codex", "chatgpt_event_task_via_slack", 0, allow_unverified=True)   # explicit opt-in
        w.job("B"); w.queue.dispatch(); w.wake.flush()
        self.assertEqual(calls[-1], "via_slack")

    def test_only_administrator_changes_routes(self):
        with self.assertRaises(PermissionDenied):
            self.w.wake.set_route(self.w.a["jinx"], "codex", "slack_marker", 1)

    def test_failed_adapter_falls_through_to_next_route(self):
        w = self.w
        order = []
        def bad(m): order.append("bridge"); raise RuntimeError("browser crashed")
        w.registry.register(CallbackAdapter("slack_router_chatgpt_bridge", PARTIAL, "t", bad))
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: order.append("marker") or "ok"))
        w.wake.set_route(w.a["john"], "codex", "slack_router_chatgpt_bridge", 1)
        w.wake.set_route(w.a["john"], "codex", "slack_marker", 2)
        w.job("A"); w.queue.dispatch(); sent = w.wake.flush()
        self.assertEqual(order, ["bridge", "marker"])
        d = w.store.one("SELECT * FROM deliveries WHERE job_id='A'")
        self.assertEqual((d["state"], d["adapter"]), ("sent", "slack_marker"))

    def test_all_routes_failing_still_reaches_worker_by_pull_and_fallback_digest(self):
        w = self.w
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: (_ for _ in ()).throw(RuntimeError("down"))))
        w.wake.set_route(w.a["john"], "codex", "slack_marker", 1)
        w.job("A"); w.queue.dispatch(); w.wake.flush()
        d = w.store.one("SELECT * FROM deliveries WHERE job_id='A'")
        self.assertEqual(d["state"], "failed")
        digest = w.queue.fallback_digest()
        self.assertIn({"kind": "waiting_for_ack", "job_id": "A", "delivery_id": d["id"], "delivery_state": "failed"}, digest["codex"])
        items = w.queue.inbox(w.a["codex"])                         # what the hourly routine / bot pull sees
        self.assertEqual(items[0]["job_id"], "A")
        ack = w.queue.ack(w.a["codex"], items[0]["delivery_id"])    # ack still valid before the deadline
        self.assertEqual(w.state("A"), "running")

    def test_no_routes_means_failed_delivery_not_a_crash(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); w.wake.flush()
        self.assertEqual(w.store.one("SELECT state, detail FROM deliveries")["state"], "failed")

    def test_wake_is_never_sent_for_superseded_delivery(self):
        w = self.w
        got = []
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: got.append(m) or "ok"))
        w.wake.set_route(w.a["john"], "codex", "slack_marker", 1)
        w.job("A"); w.queue.dispatch()
        w.queue.pause_job(w.a["morc"], "A", w.rev("A"), "wait")      # supersedes the pending wake
        w.wake.flush()
        self.assertEqual(got, [])

    def test_fallback_digest_names_who_must_act_and_is_content_free(self):
        w = self.w
        w.job("N", requires_approval=True, title="needs john")
        w.job("R", requires_review=True); w.queue.dispatch(); w.finish("R")
        w.job("Z", max_attempts=1); w.queue.dispatch(); w.finish("Z", status="failed")
        d = w.queue.fallback_digest()
        self.assertIn("needs_approval", [i["kind"] for i in d["john"]])
        self.assertIn("needs_review", [i["kind"] for i in d["cursor"]])
        self.assertTrue(all(set(i) <= {"kind", "job_id", "project", "reason", "seconds", "delivery_id", "delivery_state"}
                            for items in d.values() for i in items))
        w.job("S"); w.queue.dispatch(); w.take("S"); w.clock.advance(400)
        self.assertIn("stale_heartbeat", [i["kind"] for i in w.queue.fallback_digest()["morc"]])


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.w = World(cfg=Config(project_max_running=5))

    def churn(self):
        w = self.w
        w.job("A"); w.job("B", deps=("A",)); w.queue.dispatch(); w.finish("A"); w.queue.dispatch(); w.take("B")

    def test_chain_verifies_and_every_transition_is_recorded_with_actor(self):
        w = self.w
        self.churn()
        ok, bad, why = w.store.audit.verify()
        self.assertTrue(ok, why)
        acts = w.audit_actions("A")
        for a in ("job.enqueue", "job.dispatch", "job.ack", "job.complete"):
            self.assertIn(a, acts)
        rows = w.store.audit.trail("A")
        self.assertEqual({r["actor"] for r in rows}, {"jinx", "codex", "system:orchestrator"})
        self.assertTrue(all(r["actor_kind"] and r["identity_source"] for r in rows))
        self.assertIn("job.promoted", w.audit_actions("B"))

    def test_audit_rows_cannot_be_updated_or_deleted(self):
        self.churn()
        c = self.w.store.conn
        with self.assertRaises(self.w.store.DatabaseError):
            c.execute("UPDATE audit SET actor='someone' WHERE seq=1")
        with self.assertRaises(self.w.store.DatabaseError):
            c.execute("DELETE FROM audit WHERE seq=1")

    def test_tampering_after_dropping_triggers_is_detected(self):
        w = self.w
        self.churn()
        c = w.store.conn
        c.execute(drop_trigger(c, "audit_no_update"))
        c.execute("UPDATE audit SET actor='nobody' WHERE seq=3")
        ok, bad, why = w.store.audit.verify()
        self.assertFalse(ok); self.assertEqual(bad, 3)

    def test_deleted_middle_row_and_truncated_tail_are_detected(self):
        w = self.w
        self.churn()
        cp = w.store.audit.checkpoint()
        w.job("C")
        c = w.store.conn
        c.execute(drop_trigger(c, "audit_no_delete"))
        c.execute("DELETE FROM audit WHERE seq=2")
        self.assertFalse(w.store.audit.verify()[0])
        w2 = World(cfg=Config(project_max_running=5))
        w2.job("A"); w2.job("B")
        cp2 = w2.store.audit.checkpoint()
        w2.job("C")
        w2.store.conn.execute(drop_trigger(w2.store.conn, "audit_no_delete"))
        w2.store.conn.execute("DELETE FROM audit WHERE seq > ?", (cp2[0] - 1,))     # chop the tail (chain itself still valid)
        self.assertTrue(w2.store.audit.verify()[0])                                 # chain alone cannot see tail loss
        ok, seq, why = w2.store.audit.verify(checkpoint=cp2)
        self.assertFalse(ok); self.assertIn("truncated", why)

    def test_failed_transaction_leaves_no_audit_row_and_no_state_change(self):
        w = self.w
        w.job("A")
        n = w.store.one("SELECT COUNT(*) n FROM audit")["n"]
        r0 = w.rev("A")
        with self.assertRaises(ConflictError):
            w.queue.update(w.a["jinx"], "A", r0 - 1, priority=4)
        self.assertEqual(w.store.one("SELECT COUNT(*) n FROM audit")["n"], n)
        self.assertEqual(w.rev("A"), r0)

    def test_audit_holds_no_prompt_or_secret_material(self):
        w = self.w
        self.churn()
        blob = json.dumps([dict(r) for r in w.store.all("SELECT * FROM audit")])
        for needle in ("lease_token", "hunter2", "prompt text", "nlk_", "BEGIN PRIVATE"):
            self.assertNotIn(needle, blob)
        tok = w.queue._token("B", 1, "codex")
        self.assertNotIn(tok, blob)


class ProgressTests(unittest.TestCase):
    def test_readonly_snapshot_reads_views_only_and_flags_stale(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "q.sqlite3")
            w = World(path, cfg=Config(project_max_running=5))
            w.job("A", title="Build login"); w.job("B", deps=("A",), title="Test login"); w.job("C", title="Docs")
            w.queue.dispatch(); w.take("A"); w.clock.advance(30)
            w.queue.heartbeat(w.a["codex"], "A", 1, w.queue._token("A", 1, "codex"), "running tests 12/40")
            snap = progress.snapshot(path, now=w.clock.now())
            by = {r["id"]: r for r in snap["jobs"]}
            self.assertEqual(snap["stages"]["running"], 1)
            self.assertEqual(by["A"]["activity"], "running tests 12/40")
            self.assertEqual(by["B"]["depends_on"], ["A"]); self.assertEqual(by["B"]["state"], "pending")
            self.assertFalse(snap["any_stale"])
            snap2 = progress.snapshot(path, now=w.clock.now() + 400)
            self.assertTrue(snap2["any_stale"]); self.assertTrue({r["id"]: r for r in snap2["jobs"]}["A"]["stale"])
            self.assertEqual(snap2["jobs"][0]["elapsed_s"] >= 400, True)
            text = json.dumps(snap)
            for needle in ("lease", "token", "delivery", "prompt_hash", "spec_hash", "sig"):
                self.assertNotIn(needle, text)
            w.queue.pause_queue(w.a["morc"], "project", P, 0)
            self.assertEqual(progress.snapshot(path, now=w.clock.now())["controls"], [{"scope_kind": "project", "scope_value": P, "state": "paused"}])

    def test_progress_connection_cannot_write_or_read_private_tables(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "q.sqlite3")
            w = World(path)
            w.job("A")
            ro = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            with self.assertRaises(sqlite3.OperationalError):
                ro.execute("UPDATE jobs SET state='succeeded'")
            ro.close()
            snap = progress.snapshot(path, now=w.clock.now())
            self.assertNotIn("requested_by", snap["jobs"][0])


class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "q.sqlite3")
        self.w = World(self.path, cfg=Config(project_max_running=5))

    def tearDown(self):
        self.tmp.cleanup()

    def race(self, fn, n=8):
        results, barrier = [], threading.Barrier(n)
        def run(i):
            s = World(self.path, cfg=Config(project_max_running=5))
            s.clock = self.w.clock
            barrier.wait()
            try:
                results.append(("ok", fn(s, i)))
            except Exception as e:
                results.append(("err", e))
            finally:
                s.store.close()
        ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
        [t.start() for t in ts]; [t.join() for t in ts]
        return results

    def test_many_dispatchers_create_exactly_one_lease_and_one_wake(self):
        self.w.job("A")
        res = self.race(lambda s, i: s.queue.dispatch())
        self.assertEqual(sum(len(r[1]) for r in res if r[0] == "ok"), 1)
        self.assertEqual(self.w.store.one("SELECT COUNT(*) n FROM leases")["n"], 1)
        self.assertEqual(self.w.store.one("SELECT COUNT(*) n FROM deliveries")["n"], 1)

    def test_concurrent_updates_with_same_revision_exactly_one_wins(self):
        self.w.job("A")
        r0 = self.w.rev("A")
        res = self.race(lambda s, i: s.queue.update(s.a["jinx"], "A", r0, priority=i + 1))
        self.assertEqual(sum(1 for r in res if r[0] == "ok"), 1)
        self.assertTrue(all(isinstance(r[1], ConflictError) for r in res if r[0] == "err"))
        self.assertEqual(self.w.rev("A"), r0 + 1)

    def test_concurrent_identical_completions_apply_once(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        res = self.race(lambda s, i: s.queue.complete(s.a["codex"], "A", ack["epoch"], ack["lease_token"], "k1", "ok", H("r")))
        self.assertTrue(all(r[0] == "ok" for r in res), [r for r in res if r[0] == "err"])
        self.assertEqual(sum(1 for r in res if not r[1]["duplicate"]), 1)
        self.assertEqual(w.audit_actions("A").count("job.complete"), 1)
        self.assertTrue(w.store.audit.verify()[0])

    def test_racing_handoff_and_completion_one_side_wins_cleanly(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        r0 = w.rev("A")
        def fn(s, i):
            if i % 2:
                return ("handoff", s.queue.handoff(s.a["jinx"], "A", r0, "claude", "race"))
            return ("complete", s.queue.complete(s.a["codex"], "A", ack["epoch"], ack["lease_token"], "k", "ok", H("r")))
        res = self.race(fn)
        wins = {r[1][0] for r in res if r[0] == "ok" and not (r[1][0] == "complete" and r[1][1].get("duplicate"))}
        self.assertEqual(len(wins), 1)                 # never both
        self.assertIn(w.state("A"), ("succeeded", "ready"))
        self.assertTrue(w.store.audit.verify()[0])


if __name__ == "__main__":
    unittest.main()
