import json
import unittest

from .helpers import *
from nullink_jobq.identity import make_envelope


def env(w, sender, type_, payload, **kw):
    w._n += 1
    return make_envelope(kw.get("key") or w.keyring.get(sender), kw.get("signed_as", sender), type_, payload,
                         kw.get("event_id", f"e{w._n}"), kw.get("ts", w.clock.now()), kw.get("nonce", f"n{w._n}"))


class EventTests(unittest.TestCase):
    def setUp(self):
        self.w = World(cfg=Config(project_max_running=5))
        self.sent = []
        self.w.registry.register(CallbackAdapter("slack_marker", VERIFIED, "test", lambda m: self.sent.append(m) or "ok"))
        for p in ("codex", "claude", "jinx"):
            self.w.wake.set_route(self.w.a["john"], p, "slack_marker", 1)

    def enqueue(self, w, jid="J1", **extra):
        return w.send("jinx", "job.enqueue", {"job_id": jid, "project": P, "title": "t " + jid, "prompt_hash": H(jid), **extra})

    # ---- authentication ----
    def test_valid_signed_event_is_accepted_and_actor_comes_from_the_signature(self):
        w = self.w
        r = self.enqueue(w)
        self.assertTrue(r["ok"], r)
        self.assertEqual(w.row("J1")["requested_by"], "jinx")
        a = w.store.one("SELECT * FROM audit WHERE action='job.enqueue'")
        self.assertEqual((a["actor"], a["identity_source"]), ("jinx", "signed_event"))

    def test_bad_signature_unknown_sender_revoked_sender_and_stale_timestamp(self):
        w = self.w
        good = env(w, "jinx", "inbox.list", {})
        bad = dict(good, sig="0" * 64)
        self.assertEqual(w.router.handle(bad)["error"], "bad_signature")
        tampered = dict(good, payload={"x": 1})
        self.assertEqual(w.router.handle(tampered)["error"], "bad_signature")
        ghost = make_envelope(b"k" * 32, "ghost", "inbox.list", {}, "g1", w.clock.now(), "gn1")
        self.assertEqual(w.router.handle(ghost)["error"], "unknown_sender")
        old = env(w, "jinx", "inbox.list", {}, ts=w.clock.now() - 1000)
        self.assertEqual(w.router.handle(old)["error"], "stale_timestamp")
        w.principals.set_status(w.a["john"], "gemini", "suspended", "x")
        self.assertEqual(w.router.handle(env(w, "gemini", "inbox.list", {}))["error"], "sender_inactive")
        self.assertGreaterEqual(w.store.one("SELECT COUNT(*) n FROM audit WHERE action='auth.rejected'")["n"], 5)

    def test_impersonation_with_another_bots_name_fails_signature(self):
        w = self.w
        forged = env(w, "claude", "job.cancel", {"job_id": "J1", "expected_revision": 1, "reason": "x"},
                     key=w.keyring.get("claude"), signed_as="jinx")       # claude's key, jinx's name
        self.assertEqual(w.router.handle(forged)["error"], "bad_signature")

    def test_payload_cannot_name_an_actor_or_carry_unknown_fields(self):
        w = self.w
        r = w.send("codex", "job.enqueue", {"job_id": "J9", "project": P, "title": "t", "prompt_hash": H("9"), "requested_by": "jinx"})
        self.assertFalse(r["ok"]); self.assertEqual(r["error"], "validation")
        r = w.send("codex", "job.approve", {"job_id": "J1", "expected_revision": 1, "approved_by": "john"})
        self.assertEqual(r["error"], "validation")

    def test_replay_same_nonce_new_event_id_is_refused(self):
        w = self.w
        e1 = env(w, "jinx", "inbox.list", {}, nonce="same")
        self.assertTrue(w.router.handle(e1)["ok"])
        e2 = env(w, "jinx", "inbox.list", {}, nonce="same")
        self.assertEqual(w.router.handle(e2)["error"], "replay")

    def test_duplicate_event_returns_stored_response_without_reapplying(self):
        w = self.w
        e = env(w, "jinx", "job.enqueue", {"job_id": "J1", "project": P, "title": "t", "prompt_hash": H("1")})
        r1 = w.router.handle(e)
        r2 = w.router.handle(e)
        self.assertFalse(r1["duplicate"]); self.assertTrue(r2["duplicate"])
        self.assertEqual(r1["result"], r2["result"])
        self.assertEqual(w.audit_actions("J1").count("job.enqueue"), 1)

    def test_event_id_reuse_with_a_different_body_is_refused(self):
        w = self.w
        self.assertTrue(w.router.handle(env(w, "jinx", "inbox.list", {}, event_id="same-id"))["ok"])
        r = w.router.handle(env(w, "jinx", "job.cancel", {"job_id": "J1", "expected_revision": 1, "reason": "x"}, event_id="same-id"))
        self.assertEqual(r["error"], "event_id_reuse")

    def test_rate_limit_per_sender(self):
        w = self.w
        w.router.RATE_LIMIT = 5
        res = [w.send("jinx", "inbox.list", {})["ok"] for _ in range(8)]
        self.assertEqual(res, [True] * 5 + [False] * 3)
        self.assertTrue(w.send("codex", "inbox.list", {})["ok"])          # other senders unaffected

    def test_payload_validation_blocks_secrets_oversize_and_bad_types(self):
        w = self.w
        self.assertEqual(self.enqueue(w, "J2", spec_ref="ssh -i key password=hunter2")["error"], "validation")
        self.assertEqual(w.send("jinx", "job.enqueue", {"job_id": "J3", "project": P, "title": "x" * 500, "prompt_hash": H("3")})["error"], "validation")
        self.assertEqual(w.send("jinx", "job.enqueue", {"job_id": "J4", "project": P, "title": "t", "prompt_hash": "not-a-hash"})["error"], "validation")
        self.assertEqual(w.send("jinx", "job.enqueue", {"job_id": "J5", "project": P, "title": "t", "prompt_hash": H("5"), "priority": "high"})["error"], "validation")
        self.assertEqual(w.send("jinx", "no.such.type", {})["error"], "validation")
        stored = json.dumps([dict(r) for r in w.store.all("SELECT * FROM events")])
        self.assertNotIn("hunter2", stored)
        self.assertNotIn("hunter2", json.dumps([dict(r) for r in w.store.all("SELECT * FROM audit")]))

    # ---- authorization (no privilege escalation) ----
    def test_events_cannot_escalate_privileges(self):
        w = self.w
        self.enqueue(w, "J1", requires_approval=True)
        rev = w.rev("J1")
        attempts = [
            ("jinx", "job.approve", {"job_id": "J1", "expected_revision": rev}),
            ("codex", "job.approve", {"job_id": "J1", "expected_revision": rev}),
            ("morc", "queue.stop", {"scope": "global", "expected_version": 0, "reason": "x"}),
            ("jinx", "queue.pause", {"scope": "global", "expected_version": 0}),
            ("jinx", "role.bind", {"project": P, "scope_kind": "project", "role": "supervisor", "principal": "jinx", "expected_version": 1, "reason": "x"}),
            ("codex", "role.bind", {"project": P, "scope_kind": "module", "scope_value": "m", "role": "worker", "principal": "codex", "expected_version": 0, "reason": "x"}),
            ("sentinel", "job.release_quarantine", {"job_id": "J1", "expected_revision": rev, "reason": "x"}),
            ("claude", "job.enqueue", {"job_id": "J7", "project": P, "title": "t", "prompt_hash": H("7")}),
        ]
        for sender, typ, payload in attempts:
            r = w.send(sender, typ, payload)
            self.assertFalse(r["ok"], (sender, typ))
            self.assertEqual(r["error"], "permission_denied", (sender, typ, r))
        self.assertEqual(w.state("J1"), "awaiting_approval")
        denied = w.store.one("SELECT COUNT(*) n FROM audit WHERE action='event.rejected' AND result='permission_denied'")["n"]
        self.assertEqual(denied, len(attempts))                       # every refusal is audited, with who and what

    def test_only_the_administrator_event_can_approve(self):
        w = self.w
        self.enqueue(w, "J1", requires_approval=True)
        r = w.send("john", "job.approve", {"job_id": "J1", "expected_revision": w.rev("J1")})
        self.assertTrue(r["ok"], r)
        self.assertEqual(w.state("J1"), "dispatched")                 # approval -> ready -> auto-dispatched (after_commit)

    def test_stale_revision_through_events_is_a_conflict_not_a_lost_update(self):
        w = self.w
        self.enqueue(w, "J1", requires_approval=True)
        rev = w.rev("J1")
        self.assertTrue(w.send("jinx", "job.update", {"job_id": "J1", "expected_revision": rev, "priority": 3})["ok"])
        r = w.send("jinx", "job.update", {"job_id": "J1", "expected_revision": rev, "priority": 9})
        self.assertEqual(r["error"], "conflict")
        self.assertEqual(w.row("J1")["priority"], 3)

    # ---- end to end through the router with acknowledgment ----
    def test_full_flow_enqueue_wake_ack_heartbeat_complete_and_dependent_dispatch(self):
        w = self.w
        self.enqueue(w, "A"); self.enqueue(w, "B", deps=["A"])
        self.assertEqual([m.recipient for m in self.sent], ["codex"])          # B is not woken yet
        inbox = w.send("codex", "inbox.list", {})["result"]["items"]
        self.assertEqual(len(inbox), 1)
        ack = w.send("codex", "delivery.ack", {"delivery_id": inbox[0]["delivery_id"]})["result"]
        hb = w.send("codex", "job.heartbeat", {"job_id": "A", "epoch": ack["epoch"], "lease_token": ack["lease_token"], "activity": "tests 12/40"})
        self.assertTrue(hb["ok"], hb)
        done = w.send("codex", "job.complete", {"job_id": "A", "epoch": ack["epoch"], "lease_token": ack["lease_token"],
                                                 "completion_key": "c1", "status": "ok", "result_hash": H("res"), "artifact_ref": "branch:job/A"})
        self.assertTrue(done["ok"], done)
        self.assertEqual([m.job_id for m in self.sent], ["A", "B"])             # completion auto-dispatched B and woke its worker
        self.assertEqual(w.state("B"), "dispatched")

    def test_another_bot_cannot_ack_or_complete_for_the_holder(self):
        w = self.w
        self.enqueue(w, "A")
        d = w.store.one("SELECT id FROM deliveries WHERE job_id='A'")["id"]
        r = w.send("claude", "delivery.ack", {"delivery_id": d})
        self.assertEqual((r["ok"], r["error"]), (False, "impersonation"))
        ack = w.send("codex", "delivery.ack", {"delivery_id": d})["result"]
        r = w.send("claude", "job.complete", {"job_id": "A", "epoch": ack["epoch"], "lease_token": ack["lease_token"],
                                              "completion_key": "x", "status": "ok", "result_hash": H("r")})
        self.assertEqual(r["error"], "impersonation")
        self.assertEqual(w.state("A"), "running")

    def test_completion_event_is_idempotent_across_retries_with_new_event_ids(self):
        w = self.w
        self.enqueue(w, "A")
        d = w.store.one("SELECT id FROM deliveries WHERE job_id='A'")["id"]
        ack = w.send("codex", "delivery.ack", {"delivery_id": d})["result"]
        body = {"job_id": "A", "epoch": ack["epoch"], "lease_token": ack["lease_token"], "completion_key": "c1",
                "status": "ok", "result_hash": H("r")}
        r1 = w.send("codex", "job.complete", body)
        r2 = w.send("codex", "job.complete", body)                        # client retry: new event id, same completion key
        self.assertTrue(r1["ok"] and r2["ok"])
        self.assertTrue(r2["result"]["duplicate"])
        self.assertEqual(w.audit_actions("A").count("job.complete"), 1)
        r3 = w.send("codex", "job.complete", dict(body, result_hash=H("different")))
        self.assertEqual(r3["error"], "conflicting_completion")

    def test_ack_ack_is_idempotent_and_returns_same_token(self):
        w = self.w
        self.enqueue(w, "A")
        d = w.store.one("SELECT id FROM deliveries WHERE job_id='A'")["id"]
        a1 = w.send("codex", "delivery.ack", {"delivery_id": d})["result"]
        a2 = w.send("codex", "delivery.ack", {"delivery_id": d})["result"]
        self.assertEqual(a1["lease_token"], a2["lease_token"])
        self.assertEqual(w.row("A")["attempts"], 1)

    def test_availability_event_self_report_only(self):
        w = self.w
        self.assertTrue(w.send("codex", "principal.availability", {"principal": "codex", "availability": "limited", "until": w.clock.now() + 99})["ok"])
        self.assertEqual(w.send("codex", "principal.availability", {"principal": "claude", "availability": "offline"})["error"], "permission_denied")


if __name__ == "__main__":
    unittest.main()
