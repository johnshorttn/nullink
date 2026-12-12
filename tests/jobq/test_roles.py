import unittest

from .helpers import *


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.w = World(cfg=Config(project_max_running=5))

    def test_bindings_are_versioned_never_edited(self):
        w = self.w
        cur = w.roles.current(P, "project", "", "worker")
        self.assertEqual((cur["principal_id"], cur["version"]), ("codex", 1))
        w.roles.bind(w.a["john"], P, "project", "", "worker", "gemini", 1, "rotate")
        rows = w.store.all("SELECT principal_id, version, status FROM role_bindings WHERE role='worker' ORDER BY version")
        self.assertEqual([(r["principal_id"], r["version"], r["status"]) for r in rows],
                         [("codex", 1, "superseded"), ("gemini", 2, "active")])

    def test_stale_expected_version_is_a_conflict(self):
        w = self.w
        w.roles.bind(w.a["john"], P, "project", "", "worker", "gemini", 1, "rotate")
        with self.assertRaises(ConflictError):
            w.roles.bind(w.a["john"], P, "project", "", "worker", "claude", 1, "stale")
        self.assertEqual(w.roles.current(P, "project", "", "worker")["principal_id"], "gemini")

    def test_database_refuses_two_active_holders_for_one_slot(self):
        w = self.w
        import sqlite3
        with self.assertRaises(w.store.IntegrityError):
            w.store.conn.execute("INSERT INTO role_bindings(project,scope_kind,scope_value,role,principal_id,version,status,created_by,created_at) "
                                 "VALUES('nbis','project','','worker','claude',9,'active','x',0)")

    def test_most_specific_scope_wins(self):
        w = self.w
        j = w.a["john"]
        w.roles.bind(j, P, "module", "billing", "reviewer", "gemini", 0, "")
        w.roles.bind(j, P, "worker", "codex", "reviewer", "claude", 0, "")
        self.assertEqual(w.roles.resolve("reviewer", P)["principal_id"], "cursor")
        self.assertEqual(w.roles.resolve("reviewer", P, module="billing")["principal_id"], "gemini")
        self.assertEqual(w.roles.resolve("reviewer", P, module="billing", worker="codex")["principal_id"], "claude")
        self.assertEqual(w.roles.resolve("reviewer", P, module="other", worker="claude")["principal_id"], "cursor")

    def test_worker_role_cannot_be_scoped_to_a_worker(self):
        with self.assertRaises(ValidationError):
            self.w.roles.bind(self.w.a["john"], P, "worker", "codex", "worker", "claude", 0, "")

    def test_module_scoped_worker_gets_that_modules_jobs(self):
        w = self.w
        w.roles.bind(w.a["john"], P, "module", "ui", "worker", "gemini", 0, "")
        w.job("A", module="ui"); w.job("B", module="api")
        out = {o["job_id"]: o["recipient"] for o in w.queue.dispatch()}
        self.assertEqual(out["A"], "gemini")
        self.assertEqual(out["B"], "codex")

    def test_wake_recipient_is_resolved_at_dispatch_time_not_enqueue_time(self):
        w = self.w
        w.job("A", requires_approval=True)                   # waits; recipient is not chosen yet
        w.roles.bind(w.a["john"], P, "project", "", "worker", "gemini", 1, "worker rotated while waiting")
        w.queue.approve(w.a["john"], "A", w.rev("A"))
        out = w.queue.dispatch()
        self.assertEqual(out[0]["recipient"], "gemini")
        lease = w.store.one("SELECT binding_ref FROM leases WHERE job_id='A'")
        self.assertIn("@v2", lease["binding_ref"])           # the binding and version used are on record

    def test_preferred_worker_is_honoured_only_while_still_bound(self):
        w = self.w
        w.job("A", assigned_worker="claude")
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "claude")
        w2 = World(cfg=Config(project_max_running=5))
        w2.job("A", assigned_worker="gemini")                # gemini holds no role: ignored
        self.assertEqual(w2.queue.dispatch()[0]["recipient"], "codex")

    # ---- atomic handoff ----
    def test_handoff_swaps_holder_in_one_step_and_bumps_version(self):
        w = self.w
        r = w.roles.handoff(w.a["john"], P, "project", "", "worker", "codex", "gemini", 1, "codex retired")
        self.assertEqual(r["version"], 2)
        act = w.store.all("SELECT principal_id FROM role_bindings WHERE role='worker' AND status='active'")
        self.assertEqual([a["principal_id"] for a in act], ["gemini"])
        self.assertIn("role.handoff", w.audit_actions())

    def test_handoff_rolls_back_completely_if_any_step_fails(self):
        w = self.w
        w.job("A"); w.queue.dispatch()
        def boom(*a, **k):
            raise RuntimeError("injected failure after the swap")
        w.roles.on_change = boom
        with self.assertRaises(RuntimeError):
            w.roles.handoff(w.a["john"], P, "project", "", "worker", "codex", "gemini", 1, "x")
        cur = w.roles.current(P, "project", "", "worker")
        self.assertEqual((cur["principal_id"], cur["version"]), ("codex", 1))      # old holder still the one active holder
        self.assertEqual(w.store.one("SELECT COUNT(*) n FROM role_bindings WHERE role='worker'")["n"], 1)
        self.assertEqual(w.state("A"), "dispatched")                                # no half-applied re-dispatch
        self.assertNotIn("role.handoff", w.audit_actions())

    def test_handoff_redirects_unacknowledged_dispatch_but_not_running_work(self):
        w = self.w
        w2 = World(cfg=Config(project_max_running=5))
        w2.job("A"); w2.job("B")
        w2.queue.dispatch()
        w2.take("B")                                       # B is running with codex, A only woken
        w2.roles.handoff(w2.a["john"], P, "project", "", "worker", "codex", "gemini", 1, "rotate")
        self.assertEqual(w2.state("A"), "ready")           # redirected atomically with the swap
        self.assertEqual(w2.state("B"), "running")         # acknowledged work is not yanked
        self.assertEqual(w2.queue.dispatch()[0]["recipient"], "gemini")
        with self.assertRaises(LeaseError):                # codex's old wake for A is dead
            d = w2.store.one("SELECT * FROM deliveries WHERE job_id='A' AND recipient='codex'")
            w2.queue.ack(w2.a["codex"], d["id"])

    def test_ack_is_refused_if_binding_was_removed_after_dispatch(self):
        w = self.w
        w.job("A"); out = w.queue.dispatch()
        w.roles.revoke(w.a["john"], P, "project", "", "worker", 1, "x")      # revoke hook re-resolves the dispatch
        self.assertEqual(w.state("A"), "ready")
        with self.assertRaises(LeaseError):
            w.queue.ack(w.a["codex"], out[0]["delivery_id"])

    def test_handoff_requires_correct_from_and_version(self):
        w = self.w
        with self.assertRaises(ConflictError):
            w.roles.handoff(w.a["john"], P, "project", "", "worker", "claude", "gemini", 1, "wrong from")
        with self.assertRaises(ConflictError):
            w.roles.handoff(w.a["john"], P, "project", "", "worker", "codex", "gemini", 7, "wrong version")

    # ---- no escalation of privilege through roles ----
    def test_only_administrator_binds_privileged_roles(self):
        w = self.w
        for role in ("owner", "project_lead", "supervisor", "security"):
            with self.assertRaises(PermissionDenied, msg=role):
                w.roles.bind(w.a["jinx"], P, "module", "m", role, "gemini", 0, "")
        for who in ("codex", "claude", "morc", "cursor", "sentinel"):
            with self.assertRaises(PermissionDenied, msg=who):
                w.roles.bind(w.a[who], P, "module", "m", "worker", "gemini", 0, "")

    def test_project_lead_can_bind_worker_backup_reviewer_in_own_project_only(self):
        w = self.w
        w.roles.bind(w.a["jinx"], P, "module", "ui", "worker", "gemini", 0, "lead assigns ui worker")
        w.roles.bind(w.a["jinx"], P, "module", "ui", "reviewer", "claude", 0, "")
        w.roles.bind(w.a["john"], "other", "project", "", "worker", "codex", 0, "")
        with self.assertRaises(PermissionDenied):
            w.roles.bind(w.a["jinx"], "other", "module", "x", "worker", "gemini", 0, "")

    def test_lead_cannot_make_themself_reviewer(self):
        with self.assertRaises(PermissionDenied):
            self.w.roles.bind(self.w.a["jinx"], P, "module", "m", "reviewer", "jinx", 0, "")

    def test_owner_role_only_for_administrator_principals(self):
        w = self.w
        with self.assertRaises(PermissionDenied):
            w.roles.bind(w.a["john"], P, "project", "", "owner", "jinx", 0, "")
        w.roles.bind(w.a["john"], P, "project", "", "owner", "john", 0, "")

    def test_revoked_or_system_principals_cannot_be_bound(self):
        w = self.w
        w.principals.set_status(w.a["john"], "gemini", "revoked", "retired")
        with self.assertRaises(ValidationError):
            w.roles.bind(w.a["john"], P, "module", "m", "worker", "gemini", 0, "")
        with self.assertRaises(PermissionDenied):
            w.principals.set_status(w.a["jinx"], "codex", "suspended", "no")
        with self.assertRaises(PermissionDenied):
            w.principals.set_status(w.a["john"], "gemini", "active", "revive")

    def test_revoking_a_principal_revokes_its_leases_and_requeues_work(self):
        w = self.w
        w.job("A"); w.queue.dispatch(); who, ack = w.take("A")
        w.principals.set_status(w.a["john"], "codex", "suspended", "compromised")
        self.assertEqual(w.state("A"), "ready")
        self.assertEqual(w.row("A")["attempts"], 0)
        with self.assertRaises(LeaseError):
            w.queue.heartbeat(w.a["codex"], "A", ack["epoch"], ack["lease_token"])
        self.assertEqual(w.queue.dispatch()[0]["recipient"], "claude")

    def test_roles_grant_scope_not_new_powers_a_reviewer_cannot_stop_or_approve(self):
        w = self.w
        w.job("A", requires_approval=True)
        with self.assertRaises(PermissionDenied):
            w.queue.approve(w.a["cursor"], "A", w.rev("A"))
        with self.assertRaises(PermissionDenied):
            w.queue.stop_queue(w.a["sentinel"], "global", "", 0, "x")
        with self.assertRaises(PermissionDenied):
            w.queue.release_quarantine(w.a["sentinel"], "A", w.rev("A"))


if __name__ == "__main__":
    unittest.main()
