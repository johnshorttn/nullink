"""co_lead role and lead submission intake (2026-12-15: Morc co-lead beside Jinx; leads submit to Codex/Cursor)."""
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
