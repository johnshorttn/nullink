import os
import tempfile
import unittest

from .helpers import *
from nullink_jobq.identity import make_envelope


class EndToEndTests(unittest.TestCase):
    def test_router_level_timeout_failover_and_late_ack_is_refused(self):
        w = World(cfg=Config(project_max_running=5))
        woken = []
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: woken.append((m.recipient, m.job_id)) or "ok"))
        for p in ("codex", "claude", "jinx", "morc", "john"):
            w.wake.set_route(w.a["john"], p, "slack_marker", 1)
        w.send("jinx", "job.enqueue", {"job_id": "A", "project": P, "title": "t", "prompt_hash": H("a")})
        self.assertEqual(woken, [("codex", "A")])
        first = w.store.one("SELECT id FROM deliveries WHERE recipient='codex'")["id"]
        w.clock.advance(125)                                        # codex never answers: ONE timer fires
        self.assertLessEqual(w.queue.next_deadline(), w.clock.now())
        w.queue.sweep(); w.queue.dispatch(); w.wake.flush()
        self.assertEqual(woken[-1], ("claude", "A"))
        late = w.send("codex", "delivery.ack", {"delivery_id": first})
        self.assertFalse(late["ok"])                                # the superseded/timed-out wake can no longer be used
        second = w.store.one("SELECT id FROM deliveries WHERE recipient='claude'")["id"]
        self.assertTrue(w.send("claude", "delivery.ack", {"delivery_id": second})["ok"])
        self.assertEqual(w.state("A"), "running")

    def test_escalation_reaches_lead_supervisor_and_admin_by_wake_when_failover_exhausted(self):
        w = World(cfg=Config(project_max_running=5, max_failovers=0))
        woken = []
        w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "t", lambda m: woken.append((m.recipient, m.kind)) or "ok"))
        for p in ("codex", "claude", "jinx", "morc", "john"):
            w.wake.set_route(w.a["john"], p, "slack_marker", 1)
        w.send("jinx", "job.enqueue", {"job_id": "A", "project": P, "title": "t", "prompt_hash": H("a")})
        w.clock.advance(125); w.queue.sweep(); w.wake.flush()
        self.assertEqual(sorted(r for r in woken if r[1] == "escalation"),
                         [("jinx", "escalation"), ("john", "escalation"), ("morc", "escalation")])
        # an escalation is a notice only: it carries no lease, so acking it grants nothing
        d = w.store.one("SELECT id FROM deliveries WHERE recipient='morc' AND kind='escalation'")["id"]
        res = w.send("morc", "delivery.ack", {"delivery_id": d})
        self.assertTrue(res["ok"]); self.assertNotIn("lease_token", res["result"])
        self.assertEqual(w.state("A"), "blocked")

    def test_state_survives_restart_and_expired_lease_is_recovered_by_sweep(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "q.sqlite3")
            w = World(path, cfg=Config(project_max_running=5))
            w.job("A"); w.job("B", deps=("A",)); w.queue.dispatch(); w.take("A")
            t = w.clock.now()
            w.store.close()
            w2 = World(path, cfg=Config(project_max_running=5))
            w2.clock.t = t + 1000                                   # the service was down; lease ttl has passed
            self.assertEqual(w2.state("A"), "running"); self.assertEqual(w2.state("B"), "pending")
            self.assertEqual(w2.queue.sweep()["lease_expiries"], 1)
            self.assertEqual(w2.state("A"), "ready")
            self.assertTrue(w2.store.audit.verify()[0])
            w2.store.close()

    def test_foreign_keys_and_checks_are_enforced_by_the_database(self):
        import sqlite3
        w = World()
        with self.assertRaises(w.store.IntegrityError):
            w.store.conn.execute("INSERT INTO job_deps(job_id, depends_on) VALUES('nope','nope2')")
        w.job("A")
        with self.assertRaises(w.store.IntegrityError):
            w.store.conn.execute("UPDATE jobs SET state='teleported' WHERE id='A'")
        d = w.queue.dispatch()
        with self.assertRaises(w.store.IntegrityError):               # a second active lease for the same job
            w.store.conn.execute("INSERT INTO leases(job_id,holder,epoch,status,issued_at,ack_deadline,expires_at) VALUES('A','claude',9,'active',0,0,0)")

    def test_bots_cannot_wake_each_other_through_the_queue(self):
        """No event type lets a bot send a wake to a chosen recipient: wakes come only from dispatch
        (resolved from bindings) and escalation (fixed targets), so there is no bot-to-bot wake loop."""
        w = World(cfg=Config(project_max_running=5))
        from nullink_jobq.identity import SCHEMAS
        self.assertFalse([t for t in SCHEMAS if "wake" in t or "notify" in t or "message" in t])
        for fields in SCHEMAS.values():
            self.assertFalse({"recipient", "to_principal", "notify"} & set(fields) - {"to"})


class DefenceInDepthTests(unittest.TestCase):
    """The state machine should never mark a job ready that is not dispatchable, but dispatch
    re-checks every condition anyway, so a bug, a race or a hand-edited row cannot start work."""

    def test_dispatch_rechecks_dependencies_even_if_state_says_ready(self):
        w = World(cfg=Config(project_max_running=5))
        w.job("A"); w.job("B", deps=("A",))
        w.store.conn.execute("UPDATE jobs SET state='ready' WHERE id='B'")          # simulated bug / manual edit
        out = [o["job_id"] for o in w.queue.dispatch()]
        self.assertEqual(out, ["A"])                                                  # B is NOT dispatched
        self.assertIn("dep:A:dispatched", w.queue.explain("B"))

    def test_dispatch_rechecks_approval_even_if_state_says_ready(self):
        w = World(cfg=Config(project_max_running=5))
        w.job("A", requires_approval=True)
        w.store.conn.execute("UPDATE jobs SET state='ready' WHERE id='A'")
        self.assertEqual(w.queue.dispatch(), [])
        self.assertIn("approval_missing", w.queue.explain("A"))
        w.queue.approve(w.a["john"], "A", w.rev("A"))
        # approval for an older spec is not an approval for the current one
        w.store.conn.execute("UPDATE approvals SET spec_hash='deadbeef'")
        w.store.conn.execute("UPDATE jobs SET state='ready' WHERE id='A'")
        self.assertEqual(w.queue.dispatch(), [])

    def test_dispatch_rechecks_pause_and_attempt_limit(self):
        w = World(cfg=Config(project_max_running=5))
        w.job("A")
        w.store.conn.execute("UPDATE jobs SET attempts=max_attempts WHERE id='A'")
        self.assertEqual(w.queue.dispatch(), [])
        self.assertIn("attempts_exhausted", w.queue.explain("A"))


if __name__ == "__main__":
    unittest.main()
