"""Regression tests for the medium-severity review findings in the vault server."""
import errno
import http.client
import json
import os
import secrets
import socket
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("NULLINK_TOKEN", "nlk_test_token")

import automation_backup
import finance_client
import nullvault
import nullvault_e2e as e2e
import nullvault_ext as ext
import nullvault_grants as grants
import nullvault_import as imp
import nullvault_reports as rep
import nullvault_status as st
import server
from tests import test_automation_backup as _backup
from tests import test_nullvault_e2e as _e2e
from tests import test_nullvault_ext as _ext
from tests import test_nullvault_grants as _grants
from tests import test_nullvault_import as _imp
from tests import test_nullvault_reports as _rep
from tests import test_nullvault_stage2 as _s2
from tests import test_vault_bot as _bot
from tests.test_auth import totp_code
from tests.test_nullvault import NullVaultBase


class BackupWriteTests(_backup.BackupTestCase):
    def test_failed_write_leaves_nothing_behind(self):
        full = OSError(errno.ENOSPC, "disk full")
        for name in ("fsync", "link"):
            with mock.patch.object(automation_backup.os, name, side_effect=full):
                with self.assertRaises(automation_backup.BackupError):
                    self.put()
            self.assertEqual(list((self.store / "chatgpt").iterdir()), [])
        self.assertEqual(automation_backup._writes_today(), 0)
        version = self.put()["version_id"]
        self.assertTrue(automation_backup.verify_backup("chatgpt", version)["ok"])
        self.assertEqual([p.name for p in (self.store / "chatgpt").iterdir()], [f"{version}.json.enc"])

    def test_existing_version_is_never_overwritten(self):
        version = self.put()["version_id"]
        with mock.patch.object(Path, "exists", return_value=False), \
             mock.patch.object(automation_backup, "_new_version_id", side_effect=[version, "20270101T000000Z-" + "a" * 16]):
            second = self.put()["version_id"]
        self.assertNotEqual(second, version)
        self.assertTrue(automation_backup.verify_backup("chatgpt", version)["ok"])


class FinanceOutcomeTests(unittest.TestCase):
    """A raw socket server that reads the whole request and then drops the connection."""

    def setUp(self):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.sock.close)
        for p in (mock.patch.dict(os.environ, {"FINANCE_URL": "http://127.0.0.1:%d" % self.sock.getsockname()[1]}),
                  mock.patch.object(finance_client, "_token", return_value="t" * 30)):
            p.start(); self.addCleanup(p.stop)

    def error(self, name, args, reply=b"", drop=True):
        def run():
            conn, _ = self.sock.accept()
            conn.recv(65536)
            if drop:
                conn.sendall(reply); conn.close()
        if drop is not None:
            threading.Thread(target=run, daemon=True).start()
        with self.assertRaises(ValueError) as e:
            finance_client.call_tool(name, args, "morc")
        return str(e.exception)

    def test_lost_answer_to_a_write_is_outcome_unknown(self):
        sql = {"sql": "UPDATE t SET a = a + 1"}
        self.assertIn("outcome unknown", self.error("finance_db_execute", sql))
        self.assertIn("outcome unknown", self.error("finance_db_execute", sql,
                                                    b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{"))

    def test_timeout_is_outcome_unknown_for_writes_only(self):
        with mock.patch("http.client.HTTPConnection.getresponse", side_effect=TimeoutError("timed out")):
            self.assertIn("outcome unknown", self.error("finance_db_execute", {"sql": "INSERT"}, drop=None))
            self.assertIn("unreachable", self.error("finance_db_query", {"sql": "SELECT 1"}, drop=None))
            self.assertIn("unreachable", self.error("finance_whoami", {}, drop=None))

    def test_refused_connection_is_unreachable(self):
        self.sock.close()
        self.assertEqual(self.error("finance_db_execute", {"sql": "INSERT"}, drop=None),
                         "finance API unreachable (ConnectionRefusedError)")


class AutoGrantTests(_grants.GrantBase):
    def setUp(self):
        super().setUp()
        self.tgt = self.pair_and_claim()
        self.policy()

    def policy(self, **over):
        code, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/policy", "grant_policy", extra={
            "grant_policy": {"task_id": "task-ok", "policy": "approve_always", **over}})
        self.assertEqual(code, 200, js)

    def auto_put(self, rid, task_id="task-ok"):
        gid = grants._new_id("g_")
        sealed = grants.seal_to(self.tgt["pub"], b"{}", grants.GRANT_INFO, b"aad")
        code, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/auto-put", "grant_auto", extra={"grant": {
            "grant_id": gid, "target_id": self.tgt["target_id"], "request_id": rid, "kind": "credential",
            "context_hash": "ab" * 32, "expires_at": int(time.time()) + 120, "task_id": task_id, "sealed": sealed}})
        return code, js.get("error")

    def request(self, **over):
        code, js, rid, _, _ = self.post_request(self.tgt, **over)
        self.assertEqual(code, 201, js)
        return rid

    def assertPending(self, rid):
        self.assertEqual(grants._index()["requests"][rid]["status"], "pending")
        self.assertTrue(grants._blob_path(rid).exists())

    def test_missing_or_different_task_id_is_refused(self):
        for over in ({}, {"task_id": "task-other"}):
            rid = self.request(**over)
            self.assertEqual(self.auto_put(rid), (409, "task_mismatch"))
            self.assertPending(rid)
        self.assertEqual(self.auto_put(self.request(task_id="task-ok")), (200, None))

    def test_policy_tag_and_actor_must_match(self):
        self.policy(tag="sync", actor="dnaworker")
        for over in ({}, {"tag": "sync"}, {"tag": "sync", "actor": "other"}, {"tag": "x", "actor": "dnaworker"}):
            rid = self.request(task_id="task-ok", **over)
            self.assertEqual(self.auto_put(rid), (409, "policy_mismatch"))
            self.assertPending(rid)
        self.assertEqual(self.auto_put(self.request(task_id="task-ok", tag="sync", actor="dnaworker")), (200, None))


class GrantResultTests(_grants.GrantBase):
    def result(self, tgt, **body):
        code, _, js, _ = self.req("/api/vault/grant/result", "POST", {"outcome": "filled", **body},
                                  headers=self.bearer_t(tgt))
        return code, js.get("error")

    def test_results_must_belong_to_the_target_and_are_single(self):
        a, b = self.pair_and_claim(), self.pair_and_claim()
        rid, other = self.post_request(a)[2], self.post_request(a)[2]
        gid = self.put_grant(a, rid)[2]
        for body in ({"request_id": rid}, {"grant_id": gid}, {"request_id": rid, "grant_id": gid}):
            self.assertEqual(self.result(b, **body), (404, "not_found"))
        self.assertEqual(self.result(a, request_id="r_" + "0" * 16), (404, "not_found"))
        self.assertEqual(self.result(a, request_id=other, grant_id=gid), (404, "not_found"))
        self.assertEqual(grants._index()["results"], {})
        self.assertEqual(self.result(a, request_id=rid), (201, None))
        self.assertEqual(self.result(a, grant_id=gid), (409, "result_exists"))

    def test_count_cap_and_rate_limit(self):
        a, b = self.pair_and_claim(), self.pair_and_claim()
        with mock.patch.object(grants, "MAX_RESULTS_PER_TARGET", 2):
            self.assertEqual([self.result(a)[0] for _ in range(2)], [201, 201])
            self.assertEqual(self.result(a), (429, "too_many_results"))
            self.assertEqual(self.result(b), (201, None))
        with mock.patch.object(grants, "RESULT_LIMIT", (3, 600)):
            self.assertEqual(self.result(a), (429, "rate_limited"))


class PairingImportKeyTests(_imp.ImportBase):
    def setUp(self):
        for k, v in (("NULLVAULT_GRANTS", "1"), ("NULLVAULT_GRANT_SWEEP", "0")):
            os.environ[k] = v
            self.addCleanup(os.environ.pop, k, None)
        super().setUp()
        grants.bind(nullvault, server)

    def pair(self, sk):
        tgt = _grants.GrantBase.new_target(self)
        pub = _imp.raw_pub(sk)
        code, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/target/pair", "target_pair", apk=self.v11, extra={
            "grant_target": {"target_kind": "browser", "target_pub_x": _imp.b64(tgt["pub"]), "kid": tgt["kid"],
                             "target_pub_sig": tgt["sig_pub"], "label": "Chrome",
                             "import_key": {"v": 1, "alg": "X25519", "pub": _imp.b64(pub), "kid": imp.kid_of(pub)}}})
        return code, js.get("error")

    def verified(self, sk):
        k = self.keys()[2]["keys"][0]
        return imp.verify_publication(k) and k["pub"] == _imp.b64(_imp.raw_pub(sk))

    def test_pairing_keeps_or_publishes_a_verifiable_key(self):
        self.publish()
        before = imp.published()
        self.assertEqual(self.pair(self.phone_sk), (200, None))
        self.assertEqual(imp.published(), before)
        n, new = len(self.alerts), _imp.X25519PrivateKey.generate()
        self.assertEqual(self.pair(new), (200, None))
        self.assertTrue(self.verified(new))
        self.assertIn("published a new import key", self.alerts[n])
        self.assertTrue([a for a in self.audit() if a["event"] == "import_key_published"][-1]["rotated"])
        forged = dict(self.keys()[2]["keys"][0], pub=before[self.dev["js"]["device_id"]]["pub"])
        self.assertFalse(imp.verify_publication(forged))

    def test_refused_pairing_does_not_replace_the_key(self):
        self.publish()
        with mock.patch.object(grants, "TARGET_CAP", 0):
            self.assertEqual(self.pair(_imp.X25519PrivateKey.generate()), (409, "target_cap"))
        self.assertTrue(self.verified(self.phone_sk))


class PendingDownAlertTests(_s2.S2Base):
    def test_outage_starting_in_the_alert_gap_is_reported_once(self):
        up, sent = _s2.MonitorTests.UP, []

        def tick(t, show):
            with mock.patch.object(st, "run_systemctl_show", return_value=show):
                st.monitor_tick(t)
        with mock.patch.object(nullvault, "send_alert", side_effect=sent.append):
            for t, show in ((1000, up), (1060, _s2.SHOW), (1120, _s2.SHOW), (1180, up)):
                tick(t, show)
            self.assertEqual(len(sent), 2)  # DOWN, back
            for t in range(1240, 1120 + st.ALERT_GAP, 60):
                tick(t, _s2.SHOW)
            self.assertEqual(len(sent), 2)
            for t in range(1120 + st.ALERT_GAP, 1120 + 3 * st.ALERT_GAP, 60):
                tick(t, _s2.SHOW)
            self.assertEqual(len(sent), 3)
            self.assertIn("DOWN", sent[2])
            tick(1120 + 3 * st.ALERT_GAP, up)
            self.assertIn("is back", sent[3])


class MultilineTitleTests(_rep.ReportsBase):
    def test_wrapped_titles_are_one_line_and_deletable(self):
        (self.portal / "wrapped.html").write_text("<title>Weekly\n    status &amp;\tload</title>")
        page = rep.add("page", b"<title>Two\r\nlines</title>", "p.html")
        titles = {r["id"]: r["title"] for r in rep.list_reports()}
        self.assertEqual(titles["portal.wrapped.html"], "Weekly status & load")
        self.assertEqual(titles[page["id"]], "Two lines")
        with self.assertRaises(rep.ReportError):
            rep.delete("portal.wrapped.html", "Weekly", "t")
        rep.delete("portal.wrapped.html", "Weekly status & load", "t")
        # Stored before this fix: the title on disk still has its newline.
        meta = rep.items_dir() / (page["id"] + ".json")
        meta.write_text(json.dumps({**json.loads(meta.read_text()), "title": "Two\nlines"}))
        self.assertTrue(rep.delete_batch([{"id": page["id"], "title": rep.find(page["id"])["title"]}], "t")["ok"])


class UnreadableStoreTests(_e2e.E2EBase):
    def assertRefused(self, res):
        self.assertEqual((res[0], res[1].get("error")), (503, "store_unavailable"))

    def test_unreadable_header_blocks_writes_and_init(self):
        self.init()
        f = e2e.header_file()
        for bad in ("{", "[]", "{}"):
            f.write_text(bad)
            self.assertRefused(self.w("create", rec={"title": "t", "body": "plaintext"}))
            self.assertRefused(self.w("init", "e2e", e2e_header=_e2e.header()))
            self.assertRefused(self.sync11())
            self.assertRefused(self.sync(self.dev))  # an old client is not let in either
            self.assertEqual(f.read_text(), bad)
        self.assertNotIn("plaintext", self.disk())
        f.unlink(); f.mkdir()  # a read error rather than bad JSON
        self.assertRefused(self.sync11())
        f.rmdir()
        self.assertIsNone(e2e.header())

    def test_unreadable_list_is_never_replaced(self):
        for kind, rec in (("link", {"url": "https://a.example"}), ("project", {"name": "P"}),
                          ("note", {"project_id": "x", "body": "b"})):
            f = nullvault.nv_dir() / f"{kind}s.json"
            for bad in ("{\"items\": [", "[]"):
                f.write_text(bad)
                self.assertRefused(self.w("create", kind, rec))
                self.assertEqual(f.read_text(), bad)
            f.unlink()
        self.init()
        f = nullvault.nv_dir() / "notes.json"
        f.write_text("{")
        nid = secrets.token_hex(6)
        self.assertRefused(self.w("create", "note", {"id": nid, "project_id": "x", "e2e": {}}))
        self.assertEqual(f.read_text(), "{")
        code, _, js, _ = self.req("/api/vault/links", cookie=self.owner)
        self.assertEqual(code, 200, js)
        (nullvault.nv_dir() / "links.json").write_text("{")
        self.assertRefused(self.req("/api/vault/links", cookie=self.owner)[::2])

    def test_previous_version_is_kept_except_for_notes(self):
        for url in ("https://a.example", "https://b.example"):
            self.assertEqual(self.w("create", "link", {"url": url})[0], 200)
        bak = json.loads((nullvault.nv_dir() / "links.json.bak").read_text())
        self.assertEqual([x["url"] for x in bak["items"]], ["https://a.example"])
        ext._save_list("notes.json", []); ext._save_list("notes.json", [])
        self.assertFalse((nullvault.nv_dir() / "notes.json.bak").exists())


class RegistryDamageTests(NullVaultBase):
    def tear(self, text='{"kind":"revoke","device_id":"dev_'):
        with nullvault.registry_file().open("a") as f:
            f.write(text)

    def test_torn_row_locks_known_phones_without_a_wipe(self):
        old = self.register()
        self.assertEqual(self.sync(old)[0], 200)
        self.tear()
        for _ in range(2):
            code, _, js, _ = self.sync_challenge(old)
            self.assertEqual((code, js["error"]), (403, "flagged"))
            self.assertNotIn("wipe", js)
        self.assertEqual(sum("unreadable row" in a for a in self.alerts), 1)
        code, _, js, _ = self.req("/api/vault/devices", cookie=self.owner)
        self.assertEqual((code, js["registry_intact"]), (200, False))
        self.assertEqual((js["devices"][0]["status"], js["devices"][0]["flags"]), ("flagged", ["registry_damaged"]))
        # The next row starts on its own line, so recovery (revoke, re-register) works.
        did = old["js"]["device_id"]
        self.assertEqual(self.revoke(did)[0], 200)
        new = self.register()
        self.assertEqual(self.sync(new)[0], 200)
        self.assertEqual(nullvault.devices()[did]["status"], "revoked")

    def test_missing_final_newline_is_repaired(self):
        dev = self.register()
        f = nullvault.registry_file()
        f.write_bytes(f.read_bytes().rstrip(b"\n"))
        self.assertEqual(self.sync(dev)[0], 200)
        self.assertEqual(len(self.registry()), 2)
        self.assertTrue(nullvault.registry_verify())

    def test_failed_append_is_rolled_back(self):
        self.register()
        before = nullvault.registry_file().read_bytes()
        real, calls = os.write, []

        def short(fd, data):
            calls.append(1)
            if len(calls) > 1:
                raise OSError(errno.ENOSPC, "disk full")
            return real(fd, data[:10])
        with mock.patch.object(nullvault.os, "write", short), self.assertRaises(OSError):
            nullvault.registry_append("sync_report", device_id="x")
        self.assertEqual(nullvault.registry_file().read_bytes(), before)

    def test_long_last_row_keeps_the_chain(self):
        for n in (200_000, 10, 70_000):
            nullvault.registry_append("write", pad="x" * n)
        self.assertTrue(nullvault.registry_verify())

    def test_only_new_rows_are_parsed(self):
        dev = self.register()
        did = dev["js"]["device_id"]
        nullvault.devices()["junk"] = {}
        nullvault.devices()[did]["flags"].append("junk")
        with mock.patch.object(nullvault, "_registry_apply", wraps=nullvault._registry_apply) as apply:
            for _ in range(5):
                nullvault.device_by_token("nvd_bogus")
            apply.assert_not_called()
            nullvault.registry_append("flag", device_id=did, reason="r")
            self.assertEqual((nullvault.devices()[did]["status"], nullvault.devices()[did]["flags"]), ("flagged", ["r"]))
            apply.assert_called_once()
            self.assertEqual(len([ln for ln in apply.call_args.args[1] if ln]), 1)
        # A replaced file is read from the start, even when it is longer than before.
        rows = self.registry()
        self.assertNotIn("junk", nullvault.devices())
        nullvault.registry_file().write_text(json.dumps({**rows[0], "pad": "x" * 9000}) + "\n")
        self.assertEqual(nullvault.devices()[did]["status"], "active")
        nullvault.registry_file().unlink()
        self.assertEqual(nullvault.devices(), {})


class UploadNameRaceTests(_ext.ExtBase):
    def test_same_name_uploads_keep_both_files(self):
        server.save_files([])
        h = _ext.FilesTests.files_session(self)
        blobs, uids = [b"first file", b"second, longer"], []
        for data in blobs:
            code, js = _ext.FilesTests.upload(self, data)
            self.assertEqual(code, 200, js)
            uids.append(js["upload_id"])
            conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=10)
            conn.request("POST", f"/api/vault/files/uploads/{uids[-1]}/chunk?offset=0", body=data,
                         headers={**h, "Host": "nullink.216.158.238.236.sslip.io", "X-Forwarded-Proto": "https"})
            r = conn.getresponse(); r.read(); conn.close()
            self.assertEqual(r.status, 200)
        # Hold both requests just before the move, when each has already chosen its destination.
        gate, real = threading.Barrier(2), os.replace

        def replace(src, dst):
            if any(u in str(src) for u in uids) and str(src).endswith(".part"):
                gate.wait(10)
            return real(src, dst)
        out = []
        with mock.patch.object(ext.os, "replace", replace), mock.patch.object(server, "fire_webhook"):
            ts = [threading.Thread(target=lambda u=u: out.append(
                self.req(f"/api/vault/files/uploads/{u}/complete", "POST", {}, headers=h)[0])) for u in uids]
            [t.start() for t in ts]; [t.join(20) for t in ts]
        self.assertEqual(out, [200, 200])
        self.assertFalse(gate.broken)
        files = server.load_files()
        self.assertEqual(len({f["path"] for f in files}), 2)
        self.assertEqual({(server.BASE / f["path"]).read_bytes() for f in files}, set(blobs))


class BotTotpLockTests(_bot.VaultBotTests):
    def test_code_is_checked_under_the_shared_auth_lock(self):
        held, load, verify = [], server.load_totp, server.verify_totp

        def wrap(fn):
            return lambda *a, **k: (held.append(server._auth_lock._is_owned()), fn(*a, **k))[1]
        self.fresh_codes_allowed()
        code = totp_code()
        with mock.patch.object(server, "load_totp", wrap(load)), mock.patch.object(server, "verify_totp", wrap(verify)):
            self.assertEqual(self.read(code)[0], 200)
        self.assertEqual(held, [True, True])


for _n in [n for n in dir(_bot.VaultBotTests) if n.startswith("test")]:
    setattr(BotTotpLockTests, _n, None)


if __name__ == "__main__":
    unittest.main()
