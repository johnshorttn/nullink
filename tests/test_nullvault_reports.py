"""NullVault 0.10 Reports (John 2026-11-30 12:29-12:33 AM ET): one list of portal reports (/srv/nullverse-reports),
bot work reports and Page snapshots; view; delete only after a confirmation that names the report (the request
carries the confirmed title), as a move to a trash outside the Caddy folder; restore. Phone routes: device token for
reads, K_dev-signed purpose "report" for delete/restore. Web routes: owner cookie, Origin, no Authorization header."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import nullvault
import nullvault_reports as rep
import server
from tests.test_nullvault import ORIGIN, NullVaultBase

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")


def run_node(node, *args, **kw):
    """Run Node with --jitless. The deploy hook's service sets MemoryDenyWriteExecute=true, which stops
    Node's JIT from mapping executable memory (V8 fatal error, exit -5). --jitless avoids that.
    If a Node build rejects the flag, fall back to running without it."""
    r = subprocess.run([node, "--jitless", *args], **kw)
    if r.returncode != 0 and "bad option" in (r.stderr or "") and "--jitless" in (r.stderr or ""):
        r = subprocess.run([node, *args], **kw)
    return r
PT_HTML = "<html><head><title>PowerToys 0.102 utilities</title></head><body><script>alert(1)</script>x</body></html>"


class ReportsBase(NullVaultBase):
    def setUp(self):
        super().setUp()
        self.portal = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.portal, True)
        p = mock.patch.object(server, "PORTAL_REPORTS_DIR", self.portal)
        p.start(); self.addCleanup(p.stop)
        shutil.rmtree(server.DATA / "reports", ignore_errors=True)
        rep.bind(nullvault, server)
        (self.portal / "powertoys-0.102-utilities.html").write_text(PT_HTML)
        os.utime(self.portal / "powertoys-0.102-utilities.html", (1764000000, 1764000000))
        (self.portal / "notes.txt").write_text("not a report")
        self.bot = rep.add("bot", b"# ANVIL report: fluid slice 1\n\nAll green.\n", "ANVIL-REPORT-fluid-slice1.md",
                           source="box:/workspace/forge/nullink/ANVIL-REPORT-fluid-slice1.md", by="test")

    def web(self, path, body=None, origin=ORIGIN, headers=None, cookie=True):
        h = {"Origin": origin} if origin else {}
        h.update(headers or {})
        return self.req(path, "POST" if body is not None else "GET", body, cookie=self.owner if cookie else None, headers=h)

    def ids(self, js):
        return [r["id"] for r in js["reports"]]


class StoreTests(ReportsBase):
    def test_list_merges_sources_newest_first_and_skips_non_html(self):
        items = rep.list_reports()
        self.assertEqual([r["kind"] for r in items], ["bot", "portal"])
        self.assertEqual(items[1]["id"], "portal.powertoys-0.102-utilities.html")
        self.assertEqual(items[1]["title"], "PowerToys 0.102 utilities")
        self.assertEqual(items[0]["title"], "ANVIL report: fluid slice 1")
        self.assertEqual(items[1]["web_url"], "/reports/powertoys-0.102-utilities.html")

    def test_delete_needs_the_confirmed_title_and_moves_out_of_the_served_folder(self):
        rid = "portal.powertoys-0.102-utilities.html"
        with self.assertRaises(rep.ReportError) as e:
            rep.delete(rid, "", "test")
        self.assertEqual(e.exception.error, "title_mismatch")
        with self.assertRaises(rep.ReportError):
            rep.delete(rid, "Some other report", "test")
        self.assertTrue((self.portal / "powertoys-0.102-utilities.html").exists())
        r = rep.delete(rid, "PowerToys 0.102 utilities", "test")
        self.assertFalse((self.portal / "powertoys-0.102-utilities.html").exists())
        self.assertEqual([x["id"] for x in rep.list_reports()], [self.bot["id"]])
        t = rep.list_trash()
        self.assertEqual((t[0]["trash_id"], t[0]["title"], t[0]["deleted_by"]), (r["trash_id"], "PowerToys 0.102 utilities", "test"))
        self.assertNotIn(str(self.portal), str(rep.trash_dir()))

    def test_restore_puts_portal_and_bot_reports_back_byte_for_byte(self):
        a = rep.delete("portal.powertoys-0.102-utilities.html", "PowerToys 0.102 utilities", "t")
        b = rep.delete(self.bot["id"], self.bot["title"], "t")
        self.assertEqual(rep.list_reports(), [])
        rep.restore(a["trash_id"], "t"); rep.restore(b["trash_id"], "t")
        self.assertEqual((self.portal / "powertoys-0.102-utilities.html").read_text(), PT_HTML)
        self.assertEqual(oct((self.portal / "powertoys-0.102-utilities.html").stat().st_mode & 0o777), "0o644")
        got = rep.find(self.bot["id"])
        self.assertEqual(got["sha256"], self.bot["sha256"])
        self.assertEqual(rep.read_content(got), b"# ANVIL report: fluid slice 1\n\nAll green.\n")
        self.assertEqual(rep.list_trash(), [])

    def test_restore_refuses_to_overwrite_and_unknown_ids(self):
        a = rep.delete("portal.powertoys-0.102-utilities.html", "PowerToys 0.102 utilities", "t")
        (self.portal / "powertoys-0.102-utilities.html").write_text("<title>new one</title>")
        with self.assertRaises(rep.ReportError) as e:
            rep.restore(a["trash_id"], "t")
        self.assertEqual(e.exception.error, "name_taken")
        for bad in ("t0", "../x", "t" + "0" * 16):
            with self.assertRaises(rep.ReportError):
                rep.restore(bad, "t")
        self.assertIsNone(rep.find("portal.../../etc/passwd.html"))
        self.assertIsNone(rep.find("bot.zz"))

    def test_read_only_portal_folder_refuses_cleanly(self):
        with mock.patch.object(rep, "portal_writable", return_value=False):
            with self.assertRaises(rep.ReportError) as e:
                rep.delete("portal.powertoys-0.102-utilities.html", "PowerToys 0.102 utilities", "t")
        self.assertEqual(e.exception.error, "portal_read_only")
        self.assertTrue((self.portal / "powertoys-0.102-utilities.html").exists())
        self.assertEqual(rep.list_trash(), [])

    def test_add_rules(self):
        for kind, data, name, err in (("portal", b"x", "a.html", "bad_kind"), ("bot", b"", "a.md", "empty"),
                                      ("bot", b"x", "a.exe", "bad_type"), ("bot", b"\xff\xfe", "a.md", "not_utf8"),
                                      ("page", b"x" * (rep.MAX_BYTES + 1), "a.html", "too_large")):
            with self.assertRaises(rep.ReportError) as e:
                rep.add(kind, data, name)
            self.assertEqual(e.exception.error, err)
        p = rep.add("page", b"<title>Password manager item types</title><p>x</p>", "../../item-types.html",
                    source="https://cursor.com/canvas/x")
        self.assertEqual((p["kind"], p["filename"], p["content_type"]), ("page", "item-types.html", "text/html"))
        self.assertEqual(p["title"], "Password manager item types")

    def test_cli_add_list_restore(self):
        f = Path(tempfile.mkdtemp()) / "SPARK-REPORT-v1.md"
        f.write_text("# SPARK v1 tradeoffs\nbody\n")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(nullvault.main(["report-add", "--kind", "bot", "--file", str(f), "--source", "box:x"]), 0)
        js = json.loads(out.getvalue())
        self.assertEqual((js["ok"], js["title"]), (True, "SPARK v1 tradeoffs"))
        d = rep.delete(js["id"], "SPARK v1 tradeoffs", "t")
        out = io.StringIO()
        with redirect_stdout(out):
            nullvault.main(["report-list"])
        self.assertIn("TRASH " + d["trash_id"], out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(nullvault.main(["report-restore", "--trash-id", d["trash_id"]]), 0)
        self.assertIsNotNone(rep.find(js["id"]))


class PhoneRouteTests(ReportsBase):
    def setUp(self):
        super().setUp()
        self.dev = self.register()

    def act(self, op, **kw):
        return self.signed_call(self.dev, "/api/vault/reports/act", "report", extra={"report": {"op": op, **kw}})

    def test_list_and_content_need_the_device_token(self):
        self.assertEqual(self.req("/api/vault/reports")[0], 401)
        st, _, js, _ = self.req("/api/vault/reports", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        self.assertEqual(self.ids(js), [self.bot["id"], "portal.powertoys-0.102-utilities.html"])
        st, _, js, _ = self.req("/api/vault/reports/content?id=portal.powertoys-0.102-utilities.html", headers=self.bearer(self.dev))
        self.assertEqual((st, js["content_type"], js["title"]), (200, "text/html", "PowerToys 0.102 utilities"))
        self.assertIn("PowerToys", js["text"])
        self.assertEqual(self.req("/api/vault/reports/content?id=bot.000000000000", headers=self.bearer(self.dev))[0], 404)

    def test_delete_is_signed_named_and_restorable(self):
        st, js, _, _ = self.act("delete", id=self.bot["id"], title="wrong title")
        self.assertEqual((st, js.get("error")), (409, "title_mismatch"))
        st, js, _, _ = self.act("delete", id=self.bot["id"], title=self.bot["title"])
        self.assertEqual(st, 200, js)
        tid = js["trash_id"]
        st, _, lst, _ = self.req("/api/vault/reports", headers=self.bearer(self.dev))
        self.assertNotIn(self.bot["id"], self.ids(lst))
        self.assertEqual(lst["trash"][0]["deleted_by"], "device:" + self.dev["js"]["device_id"])
        st, js, _, _ = self.act("restore", trash_id=tid)
        self.assertEqual((st, js["id"]), (200, self.bot["id"]))
        audit = server.VAULT_AUDIT_FILE.read_text()
        self.assertIn("report_delete", audit); self.assertIn("report_restore", audit)

    def test_act_needs_report_purpose_and_a_fresh_nonce(self):
        st, js, _, nonce = self.signed_call(self.dev, "/api/vault/reports/act", "sync",
                                            extra={"report": {"op": "delete", "id": self.bot["id"], "title": self.bot["title"]}})
        self.assertEqual(st, 400, js)
        st, js, _, nonce = self.act("delete", id=self.bot["id"], title=self.bot["title"])
        self.assertEqual(st, 200)
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/reports/act", "report", nonce=nonce,
                                        extra={"report": {"op": "restore", "trash_id": js["trash_id"]}})
        self.assertEqual((st, js.get("error")), (403, "nonce_invalid"))
        self.assertEqual(self.act("explode")[0], 400)


class WebRouteTests(ReportsBase):
    def test_owner_session_only(self):
        self.assertEqual(self.web("/api/reports", cookie=False)[0], 401)
        st, _, js, _ = self.web("/api/reports")
        self.assertEqual(st, 200)
        self.assertEqual(len(js["reports"]), 2)

    def test_view_is_sandboxed(self):
        st, hdrs, _, data = self.web("/api/reports/view?id=portal.powertoys-0.102-utilities.html")
        self.assertEqual(st, 200)
        h = {k.lower(): v for k, v in hdrs}
        self.assertTrue(h["content-security-policy"].startswith("sandbox"))
        self.assertIn("script-src", h["content-security-policy"].replace("default-src 'none'", "script-src"))
        self.assertEqual(h["x-content-type-options"], "nosniff")
        self.assertIn(b"PowerToys", data)
        st, hdrs, _, _ = self.web(f"/api/reports/view?id={self.bot['id']}")
        self.assertTrue(dict((k.lower(), v) for k, v in hdrs)["content-type"].startswith("text/plain"))

    def test_post_gates(self):
        body = {"id": self.bot["id"], "title": self.bot["title"]}
        self.assertEqual(self.web("/api/reports/delete", body, origin="https://evil.example")[2].get("error"), "bad_origin")
        self.assertEqual(self.web("/api/reports/delete", body, origin=None)[2].get("error"), "bad_origin")
        self.assertEqual(self.web("/api/reports/delete", body, headers={"Authorization": "Bearer x"})[0], 403)
        self.assertEqual(self.web("/api/reports/delete", body, cookie=False)[0], 401)
        self.assertIsNotNone(rep.find(self.bot["id"]))

    def test_delete_restore_upload(self):
        st, _, js, _ = self.web("/api/reports/delete", {"id": "portal.powertoys-0.102-utilities.html", "title": "nope"})
        self.assertEqual((st, js["error"]), (409, "title_mismatch"))
        st, _, js, _ = self.web("/api/reports/delete", {"id": "portal.powertoys-0.102-utilities.html",
                                                        "title": "PowerToys 0.102 utilities"})
        self.assertEqual(st, 200, js)
        self.assertFalse((self.portal / "powertoys-0.102-utilities.html").exists())
        st, _, js, _ = self.web("/api/reports/restore", {"trash_id": js["trash_id"]})
        self.assertEqual(st, 200, js)
        self.assertTrue((self.portal / "powertoys-0.102-utilities.html").exists())
        st, _, js, _ = self.web("/api/reports/upload", {"kind": "page", "filename": "item-types.html",
                                                        "content": "<title>Item types</title>hi", "source": "canvas"})
        self.assertEqual((st, js["report"]["title"]), (200, "Item types"))
        self.assertEqual(self.web("/api/reports/upload", {"kind": "portal", "filename": "x.html", "content": "x"})[0], 400)

    def test_portal_listing_still_works_and_follows_deletes(self):
        st, _, js, _ = self.req("/api/portal/reports", cookie=self.owner, host="nullverse.cloud")
        if st == 421:
            self.skipTest("portal host not configured in this test server")
        self.assertEqual(st, 200, js)
        self.assertEqual([r["url"] for r in js["reports"]], ["/reports/powertoys-0.102-utilities.html"])
        rep.delete("portal.powertoys-0.102-utilities.html", "PowerToys 0.102 utilities", "t")
        self.assertEqual(self.req("/api/portal/reports", cookie=self.owner, host="nullverse.cloud")[2]["reports"], [])
        self.assertEqual(self.req("/api/reports", cookie=self.owner, host="nullverse.cloud")[0], 404)  # not on the portal host


class TagTests(ReportsBase):
    """0.14 (John 1:45/1:46 PM ET): tags are view filters ("only show those reports from tags, such as bots or server")."""
    PT = "portal.powertoys-0.102-utilities.html"

    def test_builtin_auto_tags(self):
        (self.portal / "vps-health-watchdog.html").write_text("<title>VPS health watchdog</title>x")
        page = rep.add("page", b"<title>Guild notes</title>x", "notes.html", source="https://x/guild/alpha")
        by = {r["id"]: r for r in rep.list_reports()}
        self.assertEqual(by[self.bot["id"]]["auto_tags"], ["bots", "bot:anvil"])
        self.assertEqual(by["portal.vps-health-watchdog.html"]["auto_tags"], ["server", "portal"])
        self.assertEqual(by[page["id"]]["auto_tags"], ["page", "guild:alpha"])
        self.assertEqual(by[self.PT]["auto_tags"], ["portal"])
        self.assertEqual(rep.auto_tags({"kind": "portal", "filename": "nullmail-gmail-design-report.html", "title": "Nullmail"}), ["portal"])
        self.assertIn("bots", rep.auto_tags({"kind": "portal", "filename": "SPARK-REPORT-x.html", "title": "y"}))
        tags = [t["tag"] for t in rep.listing()["tags"]]
        self.assertEqual(tags[:2], ["bots", "server"])  # built-ins first, always offered

    def test_user_tags_persist_in_a_sidecar_without_touching_report_files(self):
        before = (self.portal / "powertoys-0.102-utilities.html").stat().st_mtime_ns
        meta_before = (rep.items_dir() / (self.bot["id"] + ".json")).read_bytes()
        r = rep.set_user_tags(self.PT, ["Tools", " tools ", "Windows  apps"])
        self.assertEqual(r["user_tags"], ["tools", "windows apps"])
        self.assertEqual(r["tags"], ["portal", "tools", "windows apps"])
        rep.set_user_tags(self.bot["id"], ["fluid"])
        self.assertEqual((self.portal / "powertoys-0.102-utilities.html").stat().st_mtime_ns, before)
        self.assertEqual((rep.items_dir() / (self.bot["id"] + ".json")).read_bytes(), meta_before)
        doc = json.loads(rep.tags_path().read_text())
        self.assertEqual(doc, {"version": 1, "tags": {self.bot["id"]: ["fluid"], self.PT: ["tools", "windows apps"]}})
        # a "restart" = a fresh read of the sidecar
        self.assertEqual(rep.find(self.PT)["user_tags"], ["tools", "windows apps"])
        rep.set_user_tags(self.PT, [])
        self.assertNotIn(self.PT, json.loads(rep.tags_path().read_text())["tags"])

    def test_tag_rules(self):
        for bad, err in ((["a:b"], "bad_tag"), ([""], "bad_tag"), ([1], "bad_tag"), ("x", "bad_tags"),
                         ([f"t{i}" for i in range(rep.TAG_MAX + 1)], "too_many_tags")):
            with self.assertRaises(rep.ReportError) as e:
                rep.set_user_tags(self.PT, bad)
            self.assertEqual(e.exception.error, err)
        with self.assertRaises(rep.ReportError) as e:
            rep.set_user_tags("bot.000000000000", ["x"])
        self.assertEqual(e.exception.error, "not_found")

    def test_filter_shows_only_reports_with_the_picked_tags(self):
        rep.set_user_tags(self.PT, ["tools"])
        self.assertEqual([r["id"] for r in rep.listing(["bots"])["reports"]], [self.bot["id"]])
        self.assertEqual([r["id"] for r in rep.listing(["tools"])["reports"]], [self.PT])
        self.assertEqual(len(rep.listing(["bots", "tools"])["reports"]), 2)
        self.assertEqual(rep.listing(["nothing"])["reports"], [])
        self.assertEqual(len(rep.listing()["reports"]), 2)

    def test_tags_travel_to_the_trash_and_back(self):
        rep.set_user_tags(self.PT, ["tools"])
        d = rep.delete(self.PT, "PowerToys 0.102 utilities", "t")
        self.assertNotIn(self.PT, json.loads(rep.tags_path().read_text())["tags"])
        self.assertEqual(rep.list_trash()[0]["user_tags"], ["tools"])
        rep.restore(d["trash_id"], "t")
        self.assertEqual(rep.find(self.PT)["user_tags"], ["tools"])

    def test_cli_add_with_tags(self):
        f = Path(tempfile.mkdtemp()) / "FORGE-REPORT-x.md"
        f.write_text("# Forge x\n")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(nullvault.main(["report-add", "--kind", "bot", "--file", str(f), "--tag", "Weekly"]), 0)
        got = rep.find(json.loads(out.getvalue())["id"])
        self.assertEqual(got["tags"], ["bots", "bot:forge", "weekly"])


class BatchDeleteTests(ReportsBase):
    PT = "portal.powertoys-0.102-utilities.html"

    def setUp(self):
        super().setUp()
        self.dev = self.register()

    def items(self):
        return [{"id": self.bot["id"], "title": self.bot["title"]}, {"id": self.PT, "title": "PowerToys 0.102 utilities"}]

    def test_store_batch_uses_the_named_delete_and_reports_each_item(self):
        its = self.items() + [{"id": self.PT, "title": "x"}, {"id": "bot.000000000000", "title": "gone"},
                              {"id": "nope", "title": ""}]
        its[1] = {"id": self.PT, "title": "wrong"}
        r = rep.delete_batch(its, "t")
        self.assertEqual((r["ok"], r["deleted"], r["failed"]), (False, 1, 4))
        self.assertEqual([x.get("error") for x in r["results"]], [None, "title_mismatch", "duplicate", "not_found", "not_found"])
        self.assertTrue((self.portal / "powertoys-0.102-utilities.html").exists())
        self.assertEqual([t["id"] for t in rep.list_trash()], [self.bot["id"]])
        rep.restore(r["results"][0]["trash_id"], "t")
        self.assertIsNotNone(rep.find(self.bot["id"]))

    def test_batch_limits(self):
        for bad in (None, [], "x"):
            with self.assertRaises(rep.ReportError) as e:
                rep.delete_batch(bad, "t")
            self.assertEqual(e.exception.error, "bad_request")
        with self.assertRaises(rep.ReportError) as e:
            rep.delete_batch([{"id": "bot.000000000000", "title": "x"}] * (rep.BATCH_MAX + 1), "t")
        self.assertEqual((e.exception.status, e.exception.error), (413, "batch_too_large"))
        self.assertEqual(len(rep.list_reports()), 2)

    def test_phone_batch_is_one_signed_request_and_cannot_be_replayed(self):
        st, js, _, nonce = self.signed_call(self.dev, "/api/vault/reports/act", "report",
                                            extra={"report": {"op": "delete_batch", "items": self.items()}})
        self.assertEqual(st, 200, js)
        self.assertEqual((js["ok"], js["deleted"], js["failed"]), (True, 2, 0))
        self.assertEqual(rep.list_reports(), [])
        self.assertEqual(len(rep.list_trash()), 2)
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/reports/act", "report", nonce=nonce,
                                        extra={"report": {"op": "delete_batch", "items": self.items()}})
        self.assertEqual((st, js.get("error")), (403, "nonce_invalid"))
        audit = server.VAULT_AUDIT_FILE.read_text()
        self.assertIn("report_delete_batch", audit)

    def test_phone_batch_needs_the_report_purpose_and_the_token(self):
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/reports/act", "sync",
                                        extra={"report": {"op": "delete_batch", "items": self.items()}})
        self.assertEqual(st, 400, js)
        self.assertEqual(self.req("/api/vault/reports/act", "POST", {"report": {"op": "delete_batch", "items": self.items()}})[0], 401)
        self.assertEqual(len(rep.list_reports()), 2)

    def test_phone_partial_failure_is_reported(self):
        its = [{"id": self.bot["id"], "title": self.bot["title"]}, {"id": self.PT, "title": "stale"}]
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/reports/act", "report",
                                        extra={"report": {"op": "delete_batch", "items": its}})
        self.assertEqual(st, 200, js)
        self.assertEqual((js["ok"], js["deleted"], js["failed"]), (False, 1, 1))
        self.assertEqual(js["results"][1], {"id": self.PT, "ok": False, "error": "title_mismatch"})

    def test_phone_tags_route_and_filter(self):
        self.assertEqual(self.req("/api/vault/reports/tags", "POST", {"id": self.PT, "tags": ["x"]})[0], 401)
        st, _, js, _ = self.req("/api/vault/reports/tags", "POST", {"id": self.PT, "tags": ["Tools"]}, headers=self.bearer(self.dev))
        self.assertEqual((st, js["user_tags"]), (200, ["tools"]))
        st, _, js, _ = self.req("/api/vault/reports/tags", "POST", {"id": self.PT, "tags": ["a:b"]}, headers=self.bearer(self.dev))
        self.assertEqual((st, js["error"]), (400, "bad_tag"))
        st, _, js, _ = self.req("/api/vault/reports?tag=tools", headers=self.bearer(self.dev))
        self.assertEqual((st, self.ids(js), js["tag_filter"]), (200, [self.PT], ["tools"]))
        self.assertEqual(js["batch_max"], rep.BATCH_MAX)
        self.assertIn("report_tags", server.VAULT_AUDIT_FILE.read_text())

    def test_web_batch_tags_and_gates(self):
        body = {"items": self.items()}
        self.assertEqual(self.web("/api/reports/delete-batch", body, origin="https://evil.example")[2].get("error"), "bad_origin")
        self.assertEqual(self.web("/api/reports/delete-batch", body, headers={"Authorization": "Bearer x"})[0], 403)
        self.assertEqual(self.web("/api/reports/delete-batch", body, cookie=False)[0], 401)
        self.assertEqual(self.web("/api/reports/tags", {"id": self.PT, "tags": ["x"]}, cookie=False)[0], 401)
        self.assertEqual(len(rep.list_reports()), 2)
        st, _, js, _ = self.web("/api/reports/tags", {"id": self.PT, "tags": ["tools"]})
        self.assertEqual((st, js["tags"]), (200, ["portal", "tools"]))
        st, _, js, _ = self.web("/api/reports?tag=bots")
        self.assertEqual(self.ids(js), [self.bot["id"]])
        st, _, js, _ = self.web("/api/reports/delete-batch", body)
        self.assertEqual((st, js["deleted"], js["failed"]), (200, 2, 0), js)
        self.assertEqual(rep.list_reports(), [])
        st, _, js, _ = self.web("/api/reports")
        self.assertEqual(len(js["trash"]), 2)


class ReportsUiWiringTests(unittest.TestCase):
    def test_section_script_and_route(self):
        html = (ROOT / "static" / "index.html").read_text()
        panel = html[html.index('id="panel-vault"'):]
        self.assertIn('id="vault-reports"', panel[:panel.index("</main>")])
        self.assertIn('<script src="/vault-reports.js?v=vr2"></script>', html)
        self.assertIn("loadVaultReports();", (ROOT / "static" / "app.js").read_text())
        self.assertIn('if path == "/vault-reports.js":', (ROOT / "server.py").read_text())

    @unittest.skipUnless(NODE, "node not installed")
    def test_js_flows(self):
        r = run_node(NODE, str(ROOT / "tests" / "js" / "vault_reports_test.js"), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK 10", r.stdout)
