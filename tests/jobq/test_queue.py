import json
import unittest

from .helpers import *


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.w = World(cfg=Config(project_max_running=5))

    # ---- enqueue ----
    def test_enqueue_is_idempotent_and_conflicts_on_different_spec(self):
        w = self.w
        r1 = w.job("J1")
        r2 = w.job("J1")
        self.assertTrue(r1["created"]); self.assertFalse(r2["created"])
        with self.assertRaises(ConflictError):
            w.job("J1", title="different title")
        with self.assertRaises(ConflictError):        # same id, different requester
            w.queue.enqueue(w.a["john"], "J1", P, "job J1", H("J1"))

    def test_only_lead_or_admin_can_enqueue(self):
        w = self.w
        for who in ("codex", "claude", "cursor", "sentinel", "gemini", "morc"):
            with self.assertRaises(PermissionDenied, msg=who):
                w.job("Jx", actor=who)
        w.job("Ja", actor="john")                          # administrator may
        w.job("Jb", actor="jinx")

    def test_prompt_text_is_never_accepted_only_a_hash(self):
        with self.assertRaises(ValidationError):
            self.w.queue.enqueue(self.w.a["jinx"], "J1", P, "t", "please do the thing with password=hunter2")

    def test_secret_in_title_is_refused(self):
        with self.assertRaises(ValidationError):
            self.w.job("J1", title="deploy with token ghp_" + "a" * 30)

    def test_open_job_quota_per_requester(self):
        w = World(cfg=Config(max_open_per_requester=3))
        for i in range(3):
            w.job(f"Q{i}")
        with self.assertRaises(PermissionDenied):
            w.job("Q3")

    # ---- dependencies ----
    def test_dependency_order_only_ready_when_prereqs_succeeded(self):
        w = self.w
        w.job("A"); w.job("B", deps=("A",)); w.job("C", deps=("A",)); w.job("D", deps=("B", "C"))
        self.assertEqual([w.state(x) for x in "ABCD"], ["ready", "pending", "pending", "pending"])
        out = w.queue.dispatch()
        self.assertEqual([o["job_id"] for o in out], ["A"])
        who, ack = w.take("A")
        self.assertEqual([w.state(x) for x in "BCD"], ["pending", "pending", "pending"])
        w.queue.dispatch()                                   # nothing new: A is not finished
        self.assertEqual(w.state("B"), "pending")
        w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "kA", "ok", H("ra"))
        self.assertEqual([w.state(x) for x in "BCD"], ["ready", "ready", "pending"])
        out = w.queue.dispatch()
        self.assertEqual(sorted(o["job_id"] for o in out), ["B", "C"])
        w.finish("B"); self.assertEqual(w.state("D"), "pending")
        w.finish("C"); self.assertEqual(w.state("D"), "ready")

    def test_dependency_cycle_rejected(self):
        w = self.w
        w.job("A"); w.job("B", deps=("A",)); w.job("C", deps=("B",))
        with self.assertRaises(ValidationError):
            w.queue.add_dep(w.a["jinx"], "A", "C", w.rev("A"))
        self.assertEqual(w.store.one("SELECT COUNT(*) n FROM job_deps")["n"], 2)

    def test_unknown_dependency_rejected(self):
        with self.assertRaises(ValidationError):
            self.w.job("A", deps=("nope",))

    def test_failed_dependency_blocks_dependents_and_requeue_recovers_them(self):
        w = self.w
        w.job("A", max_attempts=1); w.job("B", deps=("A",)); w.job("C", deps=("B",))
        w.queue.dispatch(); w.finish("A", status="failed", retryable=False)
        self.assertEqual(w.state("A"), "failed")
        self.assertEqual((w.state("B"), w.row("B")["block_reason"]), ("blocked", "dep_failed:A"))
        self.assertEqual(w.state("C"), "blocked")
        self.assertEqual(w.queue.dispatch(), [])
        w.queue.requeue(w.a["morc"], "A", w.rev("A"), "fixed upstream")
        self.assertEqual(w.state("A"), "ready")
        self.assertEqual(w.state("B"), "pending"); self.assertEqual(w.state("C"), "pending")
        w.queue.dispatch(); w.finish("A")
        self.assertEqual(w.state("B"), "ready")

    def test_cancel_cascades_to_dependents(self):
        w = self.w
        w.job("A"); w.job("B", deps=("A",))
        w.queue.cancel(w.a["jinx"], "A", w.rev("A"), "not needed")
        self.assertEqual(w.state("A"), "cancelled"); self.assertEqual(w.state("B"), "blocked")

    # ---- approval ----
    def test_approval_gate_and_spec_change_invalidates_it(self):
        w = self.w
        w.job("A", requires_approval=True)
        self.assertEqual(w.state("A"), "awaiting_approval")
        self.assertEqual(w.queue.dispatch(), [])
        with self.assertRaises(PermissionDenied):
            w.queue.approve(w.a["jinx"], "A", w.rev("A"))          # lead cannot approve
        with self.assertRaises(PermissionDenied):
            w.queue.approve(w.a["morc"], "A", w.rev("A"))
        w.queue.approve(w.a["john"], "A", w.rev("A"))
        self.assertEqual(w.state("A"), "ready")
        w.queue.update(w.a["jinx"], "A", w.rev("A"), title="now something else")   # changes the spec
        self.assertEqual(w.state("A"), "awaiting_approval")
        self.assertEqual(w.queue.dispatch(), [])
        w.queue.approve(w.a["john"], "A", w.rev("A"))
        self.assertEqual(len(w.queue.dispatch()), 1)

    def test_approval_cannot_be_faked_by_priority_or_worker_edits(self):
        w = self.w
        w.job("A", requires_approval=True)
        w.queue.update(w.a["jinx"], "A", w.rev("A"), priority=99, assigned_worker="claude")
        self.assertEqual(w.state("A"), "awaiting_approval")

    # ---- revisions ----
    def test_revision_check_rejects_stale_writers(self):
        w = self.w
        w.job("A")
        r0 = w.rev("A")
        w.queue.update(w.a["jinx"], "A", r0, priority=5)
        with self.assertRaises(ConflictError):
            w.queue.update(w.a["jinx"], "A", r0, priority=6)
        with self.assertRaises(ConflictError):
            w.queue.cancel(w.a["jinx"], "A", r0, "stale")
        self.assertEqual(w.row("A")["priority"], 5)
        self.assertGreater(w.rev("A"), r0)

    def test_started_job_cannot_be_edited(self):
        w = self.w
        w.job("A"); w.run_to_running("A")
        with self.assertRaises(InvalidTransition):
            w.queue.update(w.a["jinx"], "A", w.rev("A"), title="sneaky")

    # ---- dispatch gating ----
    def test_no_dispatch_without_bound_available_recipient(self):
        w = World(bind=False)
        j = w.a["john"]
        w.roles.bind(j, P, "project", "", "project_lead", "jinx", 0, "")
        w.job("A")
        self.assertEqual(w.queue.dispatch(), [])
        self.assertEqual(w.row("A")["block_reason"], "no_available_worker")
        w.roles.bind(j, P, "project", "", "worker", "codex", 0, "")
        self.assertEqual(len(w.queue.dispatch()), 1)

    def test_unavailable_worker_skipped_in_favour_of_backup(self):
        w = self.w
        w.principals.set_availability(w.a["codex"], "codex", "limited", w.clock.now() + 1000)
        w.job("A")
        out = w.queue.dispatch()
        self.assertEqual(out[0]["recipient"], "claude")

    def test_unavailability_expires(self):
        w = self.w
        w.principals.set_availability(w.a["codex"], "codex", "limited", w.clock.now() + 100)
        w.principals.set_availability(w.a["claude"], "claude", "offline", None)
        w.job("A")
        self.assertEqual(w.queue.dispatch(), [])
        w.clock.advance(101)
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "codex")

    def test_bot_cannot_change_another_bots_availability(self):
        with self.assertRaises(PermissionDenied):
            self.w.principals.set_availability(self.w.a["codex"], "claude", "offline", None)

    def test_project_pause_blocks_dispatch_and_resume_restores(self):
        w = self.w
        w.job("A")
        r = w.queue.pause_queue(w.a["jinx"], "project", P, 0, "freeze")
        self.assertEqual(w.queue.dispatch(), [])
        self.assertIn("queue_paused", w.queue.explain("A"))
        with self.assertRaises(ConflictError):
            w.queue.resume_queue(w.a["jinx"], "project", P, 0)          # stale version
        w.queue.resume_queue(w.a["jinx"], "project", P, r["version"])
        self.assertEqual(len(w.queue.dispatch()), 1)

    def test_global_pause_is_admin_only(self):
        w = self.w
        for who in ("jinx", "morc", "codex"):
            with self.assertRaises(PermissionDenied):
                w.queue.pause_queue(w.a[who], "global", "", 0)
        w.queue.pause_queue(w.a["john"], "global", "", 0)
        w.job("A")
        self.assertEqual(w.queue.dispatch(), [])

    def test_pause_does_not_kill_running_work(self):
        w = self.w
        w.job("A"); w.job("B")
        w.queue.dispatch()
        w.take("A")
        w.queue.pause_queue(w.a["morc"], "project", P, 0)
        who, res = w.finish("A")
        self.assertEqual(w.state("A"), "succeeded")

    def test_project_concurrency_and_lock_key(self):
        w = World(cfg=Config(project_max_running=1))
        w.job("A"); w.job("B")
        self.assertEqual(len(w.queue.dispatch()), 1)
        w2 = World(cfg=Config(project_max_running=5))
        w2.job("A", lock_key="branch:feat"); w2.job("B", lock_key="branch:feat"); w2.job("C", lock_key="branch:other")
        out = {o["job_id"] for o in w2.queue.dispatch()}
        self.assertEqual(out, {"A", "C"})
        self.assertIn("lock_busy", w2.queue.explain("B"))

    def test_priority_orders_dispatch(self):
        w = World(cfg=Config(project_max_running=1))
        w.job("low", priority=0); w.job("high", priority=10)
        self.assertEqual(w.queue.dispatch()[0]["job_id"], "high")

    # ---- stop / pause / cancel / quarantine ----
    def test_stop_halts_jobs_revokes_leases_and_cannot_be_resumed_by_a_bot(self):
        w = self.w
        w.job("A"); w.job("B"); w.job("C", deps=("A",))
        w.queue.dispatch()
        who, ack = w.take("A")
        for who in ("jinx", "morc", "codex", "sentinel"):
            with self.assertRaises(PermissionDenied):
                w.queue.stop_queue(w.a[who], "global", "", 0, "x")
        res = w.queue.stop_queue(w.a["john"], "global", "", 0, "John said stop")
        self.assertEqual(res["stopped_jobs"], 3)
        self.assertEqual({w.state(x) for x in "ABC"}, {"stopped"})
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        with self.assertRaises(LeaseError):
            w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "k", "ok", H("r"))
        self.assertEqual(w.queue.dispatch(), [])
        with self.assertRaises(PermissionDenied):
            w.queue.resume_queue(w.a["jinx"], "global", "", res["version"])
        w.queue.resume_queue(w.a["john"], "global", "", res["version"])
        self.assertEqual({w.state(x) for x in "ABC"}, {"stopped"})      # resume does not revive stopped jobs
        self.assertEqual(w.queue.dispatch(), [])

    def test_requeue_revives_stopped_work_with_a_bound(self):
        w = World(cfg=Config(project_max_running=5, max_requeues=2))
        w.job("A"); w.queue.dispatch()
        v = w.queue.stop_queue(w.a["john"], "project", P, 0, "x")["version"]
        w.queue.resume_queue(w.a["john"], "project", P, v)
        for i in range(2):
            w.queue.requeue(w.a["morc"], "A", w.rev("A"), "again")
            self.assertEqual(w.state("A"), "ready")
            w.queue.cancel(w.a["jinx"], "A", w.rev("A"), "again")
        with self.assertRaises(PermissionDenied):
            w.queue.requeue(w.a["morc"], "A", w.rev("A"), "third")
        w.queue.requeue(w.a["john"], "A", w.rev("A"), "administrator override")   # admin may
        self.assertEqual(w.state("A"), "ready")

    def test_pause_job_revokes_lease_and_resume_reevaluates(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        w.queue.pause_job(w.a["morc"], "A", w.rev("A"), "look at this")
        self.assertEqual(w.state("A"), "paused")
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        self.assertEqual(w.queue.dispatch(), [])
        w.queue.resume_job(w.a["morc"], "A", w.rev("A"))
        out = w.queue.dispatch()
        self.assertEqual(out[0]["epoch"], ack["epoch"] + 1)

    def test_worker_cannot_pause_cancel_requeue_or_approve(self):
        w = self.w
        w.job("A", requires_approval=True)
        for fn in (lambda: w.queue.pause_job(w.a["codex"], "A", w.rev("A")),
                   lambda: w.queue.cancel(w.a["codex"], "A", w.rev("A")),
                   lambda: w.queue.requeue(w.a["codex"], "A", w.rev("A")),
                   lambda: w.queue.approve(w.a["codex"], "A", w.rev("A")),
                   lambda: w.queue.stop_queue(w.a["codex"], "project", P, 0, "x")):
            with self.assertRaises(PermissionDenied):
                fn()

    def test_quarantine_is_security_only_and_release_is_admin_only(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        for who_ in ("jinx", "morc", "codex"):
            with self.assertRaises(PermissionDenied):
                w.queue.quarantine(w.a[who_], "A", w.rev("A"), "x")
        w.queue.quarantine(w.a["sentinel"], "A", w.rev("A"), "suspicious output")
        self.assertEqual(w.state("A"), "quarantined")
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        for who_ in ("sentinel", "jinx", "morc"):
            with self.assertRaises(PermissionDenied):
                w.queue.release_quarantine(w.a[who_], "A", w.rev("A"), "ok")
        with self.assertRaises(InvalidTransition):
            w.queue.resume_job(w.a["morc"], "A", w.rev("A"))
        w.queue.release_quarantine(w.a["john"], "A", w.rev("A"), "reviewed")
        self.assertEqual(w.state("A"), "ready")

    def test_pause_and_quarantine_return_reviewed_work_to_its_reviewer(self):
        w = self.w
        w.job("A", requires_review=True); w.queue.dispatch(); w.finish("A")
        w.queue.pause_job(w.a["morc"], "A", w.rev("A"), "hold")
        self.assertEqual(w.queue.resume_job(w.a["morc"], "A", w.rev("A"))["state"], "awaiting_review")
        w.queue.quarantine(w.a["sentinel"], "A", w.rev("A"), "check")
        self.assertEqual(w.queue.release_quarantine(w.a["john"], "A", w.rev("A"), "ok")["state"], "awaiting_review")
        w.queue.pause_job(w.a["morc"], "A", w.rev("A"), "hold")                     # quarantined while paused
        w.queue.quarantine(w.a["sentinel"], "A", w.rev("A"), "check")
        self.assertEqual(w.queue.release_quarantine(w.a["john"], "A", w.rev("A"), "ok")["state"], "paused")
        self.assertEqual(w.queue.resume_job(w.a["morc"], "A", w.rev("A"))["state"], "awaiting_review")
        self.assertEqual(w.queue.dispatch(), [])
        w.queue.submit_review(w.a["cursor"], "A", w.rev("A"), "approve")
        self.assertEqual(w.state("A"), "succeeded")

    def test_spec_changed_while_paused_is_run_again_not_reviewed(self):
        w = self.w
        w.job("A", requires_review=True); w.queue.dispatch(); w.finish("A")
        w.queue.pause_job(w.a["morc"], "A", w.rev("A"), "hold")
        w.queue.update(w.a["jinx"], "A", w.rev("A"), prompt_hash=H("new"))
        self.assertEqual(w.queue.resume_job(w.a["morc"], "A", w.rev("A"))["state"], "ready")

    # ---- worker side: leases, completion, retries ----
    def test_ack_requires_the_addressed_recipient(self):
        w = self.w
        w.job("A"); out = w.queue.dispatch()
        with self.assertRaises(PermissionDenied) as cm:
            w.queue.ack(w.a["claude"], out[0]["delivery_id"])
        self.assertEqual(cm.exception.code, "impersonation")

    def test_completion_is_idempotent_and_conflicts_are_refused(self):
        w = self.w
        w.job("A"); w.job("B", deps=("A",)); w.queue.dispatch(); who, ack = w.take("A")
        args = ("A", ack["epoch"], ack["lease_token"], "key-1", "ok", H("result"))
        r1 = w.queue.complete(w.a["codex"], *args)
        r2 = w.queue.complete(w.a["codex"], *args)               # retry after a lost response
        self.assertFalse(r1["duplicate"]); self.assertTrue(r2["duplicate"])
        self.assertEqual(r1["revision"], r2["revision"])
        self.assertEqual(w.store.one("SELECT COUNT(*) n FROM completions")["n"], 1)
        self.assertEqual(w.audit_actions("A").count("job.complete"), 1)
        with self.assertRaises(ConflictError):                   # same key, different result
            w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "key-1", "ok", H("other"))
        with self.assertRaises(PermissionDenied):                # someone else replaying the key
            w.queue.complete(w.a["claude"], *args)
        self.assertEqual(w.state("B"), "ready")

    def test_second_completion_for_same_attempt_with_new_key_refused(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "k1", "ok", H("r"))
        with self.assertRaises(OrchError):
            w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "k2", "ok", H("r"))

    def test_lease_checks_holder_epoch_and_token(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        base = ("A", ack["epoch"], ack["lease_token"], "k", "ok", H("r"))
        with self.assertRaises(PermissionDenied):
            w.queue.complete(w.a["claude"], *base)                            # not the holder
        with self.assertRaises(LeaseError):
            w.queue.complete(w.a["codex"], "A", ack["epoch"], "0" * 32, "k", "ok", H("r"))   # bad token
        with self.assertRaises(LeaseError):
            w.queue.complete(w.a["codex"], "A", ack["epoch"] + 1, ack["lease_token"], "k", "ok", H("r"))   # stale/forward epoch
        self.assertEqual(w.state("A"), "running")
        w.queue.complete(w.a["codex"], *base)
        self.assertEqual(w.state("A"), "succeeded")

    def test_retry_with_backoff_then_failure_after_max_attempts(self):
        w = World(cfg=Config(project_max_running=5, backoff_base=30, backoff_cap=100))
        w.job("A", max_attempts=3)
        w.queue.dispatch(); w.finish("A", status="failed", retryable=True)
        self.assertEqual(w.state("A"), "ready")
        self.assertEqual(w.queue.dispatch(), [])                      # still backing off
        self.assertIn("backoff", w.queue.explain("A"))
        w.clock.advance(31)
        self.assertEqual(len(w.queue.dispatch()), 1)
        w.finish("A", status="failed", retryable=True)
        self.assertAlmostEqual(w.row("A")["not_before"] - w.clock.now(), 60, delta=1)    # exponential
        w.clock.advance(61); w.queue.dispatch()
        w.finish("A", status="failed", retryable=True)
        self.assertEqual(w.state("A"), "failed")                      # bounded: 3 attempts
        self.assertEqual(w.row("A")["attempts"], 3)
        self.assertEqual(w.queue.dispatch(), [])

    def test_non_retryable_failure_is_terminal(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); w.finish("A", status="failed", retryable=False)
        self.assertEqual(w.state("A"), "failed")

    def test_heartbeat_extends_lease_and_expiry_triggers_retry(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        w.clock.advance(500)
        hb = w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "running tests")
        self.assertEqual(w.row("A")["last_activity"], "running tests")
        w.clock.advance(500)
        self.assertEqual(w.queue.sweep()["lease_expiries"], 0)       # heartbeat kept it alive
        w.clock.advance(700)
        self.assertEqual(w.queue.sweep()["lease_expiries"], 1)
        self.assertEqual(w.state("A"), "ready")
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        with self.assertRaises(LeaseError):                          # a late completion from the dead lease is refused
            w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "late", "ok", H("r"))

    def test_lease_expiry_exhausts_attempts(self):
        w = World(cfg=Config(project_max_running=5, backoff_base=1))
        w.job("A", max_attempts=2)
        for i in range(2):
            w.clock.advance(5)
            w.queue.dispatch(); w.take("A")
            w.clock.advance(601); w.queue.sweep()
        self.assertEqual(w.state("A"), "failed")

    def test_ack_after_window_is_refused(self):
        w = self.w
        w.job("A"); out = w.queue.dispatch()
        w.clock.advance(121)
        with self.assertRaises(LeaseError):
            w.queue.ack(w.a["codex"], out[0]["delivery_id"])

    # ---- failover / escalation ----
    def test_unacknowledged_wake_fails_over_to_backup_then_escalates(self):
        w = World(cfg=Config(project_max_running=5, max_failovers=1))
        w.job("A")
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "codex")
        w.clock.advance(121)
        self.assertEqual(w.queue.sweep()["ack_timeouts"], 1)
        self.assertEqual(w.state("A"), "ready")
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "claude")       # failover target
        w.clock.advance(121)
        res = w.queue.sweep()
        self.assertEqual(w.state("A"), "blocked"); self.assertEqual(w.row("A")["block_reason"], "no_worker")
        notified = {r["recipient"] for r in w.store.all("SELECT recipient FROM deliveries WHERE kind='escalation'")}
        self.assertEqual(notified, {"jinx", "morc", "john"})
        again = w.queue.sweep()["escalations"]; self.assertEqual(again, 0)        # deduped
        for r in w.store.all("SELECT * FROM deliveries WHERE kind='escalation'"):
            self.assertEqual(r["job_id"], "A")

    def test_escalation_when_no_candidate_is_available_for_a_while(self):
        w = self.w
        w.principals.set_availability(w.a["codex"], "codex", "offline", None)
        w.principals.set_availability(w.a["claude"], "claude", "offline", None)
        w.job("A"); w.queue.dispatch()
        self.assertEqual(w.queue.sweep()["escalations"], 0)
        w.clock.advance(301)
        self.assertEqual(w.queue.sweep()["escalations"], 3)

    def test_worker_that_missed_a_wake_does_not_strand_the_job(self):
        w = self.w                                                          # default max_failovers=2, two bound workers
        w.job("A")
        for who in ("codex", "claude"):
            self.assertEqual(w.queue.dispatch()[0]["recipient"], who)
            w.clock.advance(121); w.queue.sweep()
        self.assertEqual(w.queue.dispatch(), [])
        self.assertEqual((w.state("A"), w.row("A")["block_reason"]), ("blocked", "no_worker"))
        self.assertEqual({r["recipient"] for r in w.store.all("SELECT recipient FROM deliveries WHERE kind='escalation'")},
                         {"jinx", "morc", "john"})
        w.queue.requeue(w.a["jinx"], "A", w.rev("A"), "codex is back")
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "codex")

    def test_missed_wake_waits_for_a_backup_that_is_due_back(self):
        w = self.w
        w.principals.set_availability(w.a["claude"], "claude", "limited", w.clock.now() + 1000)
        w.job("A"); w.queue.dispatch()
        w.clock.advance(121); w.queue.sweep()
        self.assertEqual(w.queue.dispatch(), [])
        self.assertEqual((w.state("A"), w.row("A")["block_reason"]), ("ready", "no_available_worker"))
        w.clock.advance(1000); w.queue.sweep()
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "claude")

    def test_missed_wake_with_backup_offline_for_good_blocks(self):
        w = self.w
        w.principals.set_availability(w.a["claude"], "claude", "offline", None)
        w.job("A"); w.queue.dispatch()
        w.clock.advance(121); w.queue.sweep()
        self.assertEqual(w.queue.dispatch(), [])
        self.assertEqual(w.state("A"), "blocked")

    # ---- limits and handoff ----
    def test_plan_limit_hands_off_to_backup_and_refunds_the_attempt(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        r = w.queue.report_limit(w.a["codex"], "A", ack["epoch"], ack["lease_token"], retry_at=w.clock.now() + 3600)
        self.assertEqual(r["handed_to"], "claude")
        self.assertEqual(w.row("A")["attempts"], 0); self.assertEqual(w.row("A")["handoffs"], 1)
        out = w.queue.dispatch()
        self.assertEqual(out[0]["recipient"], "claude")
        self.assertEqual(w.store.one("SELECT availability FROM principals WHERE id='codex'")["availability"], "limited")
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        self.assertIn("job.auto_handoff", w.audit_actions("A"))

    def test_limit_without_backup_blocks_then_unblocks_when_worker_returns(self):
        w = self.w
        b = w.roles.current(P, "project", "", "backup")
        w.roles.revoke(w.a["john"], P, "project", "", "backup", b["version"], "none")
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        r = w.queue.report_limit(w.a["codex"], "A", ack["epoch"], ack["lease_token"], retry_at=w.clock.now() + 1000)
        self.assertIsNone(r["handed_to"]); self.assertEqual(w.state("A"), "blocked")
        self.assertEqual(w.queue.dispatch(), [])
        w.clock.advance(1001)
        self.assertEqual(w.queue.sweep()["unblocked"], 1)
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "codex")

    def test_manual_handoff_is_atomic_and_fences_the_old_holder(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        r = w.queue.handoff(w.a["codex"], "A", w.rev("A"), "claude", "out of time")     # holder may hand off
        self.assertEqual(w.state("A"), "ready")
        self.assertEqual((w.row("A")["assigned_worker"], w.row("A")["handoffs"]), ("claude", 1))
        self.assertIsNone(w.queue._active_lease(w.store.conn, "A"))
        with self.assertRaises(LeaseError):
            w.queue.complete(w.a["codex"], "A", ack["epoch"], ack["lease_token"], "k", "ok", H("r"))
        out = w.queue.dispatch()
        self.assertEqual((out[0]["recipient"], out[0]["epoch"]), ("claude", ack["epoch"] + 1))
        with self.assertRaises(PermissionDenied):
            w.queue.handoff(w.a["gemini"], "A", w.rev("A"), "codex", "grab")          # outsider
        w.take("A")
        with self.assertRaises(PermissionDenied):
            w.queue.handoff(w.a["jinx"], "A", w.rev("A"), "gemini", "to unbound bot")  # target must be bound

    def test_handoff_count_is_bounded_for_non_admins(self):
        w = World(cfg=Config(project_max_running=5, max_handoffs=2))
        w.job("A")
        for i in range(2):
            w.queue.handoff(w.a["jinx"], "A", w.rev("A"), "claude" if i % 2 == 0 else "codex", "ping")
        with self.assertRaises(PermissionDenied):
            w.queue.handoff(w.a["jinx"], "A", w.rev("A"), "codex", "ping")
        w.queue.handoff(w.a["john"], "A", w.rev("A"), "codex", "admin decides")

    # ---- review ----
    def test_review_flow_and_separation_of_duties(self):
        w = self.w
        w.job("A", requires_review=True); w.job("B", deps=("A",))
        w.queue.dispatch(); w.finish("A")
        self.assertEqual(w.state("A"), "awaiting_review"); self.assertEqual(w.state("B"), "pending")
        for who in ("codex", "jinx", "claude"):
            with self.assertRaises(PermissionDenied):
                w.queue.submit_review(w.a[who], "A", w.rev("A"), "approve")
        w.queue.submit_review(w.a["cursor"], "A", w.rev("A"), "changes_requested")
        self.assertEqual(w.state("A"), "ready")
        w.queue.dispatch(); w.finish("A")
        w.queue.submit_review(w.a["cursor"], "A", w.rev("A"), "approve")
        self.assertEqual(w.state("A"), "succeeded"); self.assertEqual(w.state("B"), "ready")

    def test_worker_who_is_also_reviewer_cannot_review_own_work(self):
        w = self.w
        w.roles.bind(w.a["john"], P, "project", "", "reviewer", "codex", w.roles.current(P, "project", "", "reviewer")["version"], "swap")
        w.job("A", requires_review=True); w.queue.dispatch(); w.finish("A")
        with self.assertRaises(PermissionDenied) as cm:
            w.queue.submit_review(w.a["codex"], "A", w.rev("A"), "approve")
        self.assertEqual(cm.exception.code, "self_review")

    def test_review_rounds_are_bounded(self):
        w = World(cfg=Config(project_max_running=5, max_review_rounds=1))
        w.job("A", requires_review=True)
        w.queue.dispatch(); w.finish("A")
        w.queue.submit_review(w.a["cursor"], "A", w.rev("A"), "changes_requested")
        w.queue.dispatch(); w.finish("A")
        w.queue.submit_review(w.a["cursor"], "A", w.rev("A"), "changes_requested")
        self.assertEqual((w.state("A"), w.row("A")["block_reason"]), ("blocked", "review_rounds_exhausted"))

    # ---- timers ----
    def test_next_deadline_gives_one_wake_time_instead_of_polling(self):
        w = self.w
        self.assertIsNone(w.queue.next_deadline())
        w.job("A"); w.queue.dispatch()
        self.assertEqual(w.queue.next_deadline(), w.clock.now() + 120)
        who, ack = w.take("A")
        self.assertEqual(w.queue.next_deadline(), w.clock.now() + 600)

    def test_expired_availability_is_cleared_so_the_timer_does_not_spin(self):
        w = self.w
        until = w.clock.now() + 100
        w.principals.set_availability(w.a["codex"], "codex", "limited", until)
        w.principals.set_availability(w.a["claude"], "claude", "offline", None)
        self.assertEqual(w.queue.next_deadline(), until)
        w.clock.advance(5000); w.queue.sweep()
        p = w.principals.get("codex")
        self.assertEqual((p["availability"], p["avail_until"]), ("available", None))
        self.assertEqual(w.principals.get("claude")["availability"], "offline")     # open-ended: not touched
        self.assertIsNone(w.queue.next_deadline())
        self.assertTrue(w.store.audit.verify()[0])

    def test_no_worker_escalation_repeats_once_per_interval_without_spinning(self):
        w = self.w
        for who in ("codex", "claude"):
            w.principals.set_availability(w.a[who], who, "offline", None)
        w.job("A"); w.queue.dispatch(); w.queue.sweep()
        self.assertEqual(w.queue.next_deadline(), w.clock.now() + 300)
        w.clock.advance(301)
        self.assertLess(w.queue.next_deadline(), w.clock.now())                     # due, not swept yet: fire now
        self.assertEqual(w.queue.sweep()["escalations"], 3)
        nd = w.queue.next_deadline()
        self.assertGreater(nd, w.clock.now()); self.assertLessEqual(nd, w.clock.now() + 3600)
        w.clock.t = nd
        self.assertEqual(w.queue.sweep()["escalations"], 3)
        self.assertEqual(w.queue.next_deadline(), nd + 3600)


if __name__ == "__main__":
    unittest.main()
