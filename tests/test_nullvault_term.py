"""NullVault 0.17 SSH console (John 2026-12-14 1:45 PM ET "Add ssh connection to nullvault app and push the code to it"):
phone key enrolment (stage -> pending -> fingerprint-signed confirm -> nulldo term-key-add), the pushed-command queue
(fixed templates only, OAuth approval alert as the first producer, expiry + refresh hint), and the root pieces
(nulldo term-key-* against a temp home, bridge op mapping, caller rules). No real OAuth request is ever approved here:
the queue only carries suggestion text, and nothing in Nullink runs it."""
import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock, TestCase

import nullvault
import nullvault_ext as ext
import nullvault_term as term
import server
from tests.test_nullvault_stage3 import S3Base
from tests.test_nullvault_power import ed_pub, load_script


class TermRouteTests(S3Base):
    def setUp(self):
        super().setUp()
        term.bind(nullvault, server)
        term.limits = ext.RateLimit()
        for n in ("state.json", "queue.json", "pending.pub"):
            try:
                (term.term_dir() / n).unlink()
            except FileNotFoundError:
                pass
        self.calls = []
        self.installed = []

    def fake_bridge(self, op, device=""):
        self.calls.append(op)
        if op == "term-key-status":
            return {"accepted": True, "rc": 0, "result": {"user": "xcn5617", "keys": self.installed, "from": "100.64.0.0/10"}}
        if op == "term-key-add":
            self.installed = [{"fingerprint": "SHA256:x", "expires": "20271214", "tag": "t"}]
            return {"accepted": True, "rc": 0, "result": {"user": "xcn5617", "fingerprint": "SHA256:x", "replaced": 0}}
        if op == "term-key-revoke":
            self.installed = []
            return {"accepted": True, "rc": 0, "result": {"removed": 1}}
        raise AssertionError(op)

    def act_(self, **o):
        return self.signed_call(self.dev, "/api/vault/term/key", "term", extra={"term": o})

    def test_flag_zero_turns_routes_off(self):
        os.environ["NULLVAULT_TERM"] = "0"
        self.addCleanup(os.environ.pop, "NULLVAULT_TERM", None)
        self.assertEqual(self.req("/api/vault/term", headers=self.bearer(self.dev))[0], 404)

    def test_get_needs_device_token(self):
        self.assertIn(self.req("/api/vault/term")[0], (401, 403))

    def test_get_carries_host_pin_saved_and_key_status(self):
        with mock.patch.object(term, "bridge", self.fake_bridge):
            st, _, js, _ = self.req("/api/vault/term", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        self.assertEqual(js["host"]["user"], "xcn5617")
        self.assertEqual(js["host"]["host_key"], "SHA256:AidnqzUjcLmU714r+UOhGdcRbhGJXF5qBGmFUsa27MY")
        self.assertEqual([t["ip"] for t in js["host"]["targets"]], ["100.93.224.4", "216.158.238.236"])
        self.assertTrue(js["key"]["available"]); self.assertIsNone(js["key"]["pending"])
        self.assertIn("oauth-pending", [s["id"] for s in js["saved"]])

    def test_stage_is_pending_only_never_installs(self):
        pub = ed_pub()
        with mock.patch.object(term, "bridge", self.fake_bridge):
            st, js, _, _ = self.act_(op="stage", pubkey=pub)
        self.assertEqual(st, 200, js)
        self.assertNotIn("term-key-add", self.calls)
        p = term.term_dir() / "pending.pub"
        self.assertEqual(p.read_text(), pub + "\n"); self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        self.assertEqual(js["fingerprint"], term.fingerprint(pub))
        self.assertEqual(js["status"]["pending"]["fingerprint"], term.fingerprint(pub))
        self.assertTrue(any("staged" in str(c) for c in self.alerts.call_args_list))

    def test_confirm_installs_only_the_matching_pending_key(self):
        pub = ed_pub()
        with mock.patch.object(term, "bridge", self.fake_bridge):
            self.assertEqual(self.act_(op="stage", pubkey=pub)[0], 200)
            st, js, _, _ = self.act_(op="confirm", fingerprint=term.fingerprint(ed_pub()))
            self.assertEqual((st, js["error"]), (409, "fingerprint_mismatch"))
            self.assertNotIn("term-key-add", self.calls)
            st, js, _, _ = self.act_(op="confirm", fingerprint=term.fingerprint(pub))
        self.assertEqual(st, 200, js)
        self.assertEqual(self.calls.count("term-key-add"), 1)
        self.assertFalse((term.term_dir() / "pending.pub").exists())
        self.assertIsNone(js["status"]["pending"])
        rows = [json.loads(l) for l in (nullvault.nv_dir() / term.LOG).read_text().splitlines()]
        self.assertEqual((rows[-1]["event"], rows[-1]["result"]), ("confirm", "ok"))
        self.assertTrue(ext.chain_verify(term.LOG)[0])

    def test_confirm_without_or_after_expired_pending(self):
        with mock.patch.object(term, "bridge", self.fake_bridge):
            st, js, _, _ = self.act_(op="confirm", fingerprint="SHA256:" + "A" * 43)
            self.assertEqual((st, js["error"]), (409, "nothing_pending"))
            pub = ed_pub()
            self.act_(op="stage", pubkey=pub)
            stt = json.loads((term.term_dir() / "state.json").read_text())
            stt["pending"]["staged_at"] -= term.PENDING_TTL + 5
            (term.term_dir() / "state.json").write_text(json.dumps(stt))
            st, js, _, _ = self.act_(op="confirm", fingerprint=term.fingerprint(pub))
        self.assertEqual((st, js["error"]), (409, "pending_expired"))
        self.assertNotIn("term-key-add", self.calls)

    def test_confirm_refuses_a_swapped_pending_file(self):
        pub = ed_pub()
        with mock.patch.object(term, "bridge", self.fake_bridge):
            self.act_(op="stage", pubkey=pub)
            (term.term_dir() / "pending.pub").write_text(ed_pub() + "\n")
            st, js, _, _ = self.act_(op="confirm", fingerprint=term.fingerprint(pub))
        self.assertEqual((st, js["error"]), (409, "fingerprint_mismatch"))
        self.assertNotIn("term-key-add", self.calls)

    def test_bad_inputs(self):
        with mock.patch.object(term, "bridge", side_effect=AssertionError("must not call")):
            for o in ({"op": "stage", "pubkey": "ssh-rsa AAAA"}, {"op": "stage", "pubkey": ed_pub() + ' x\ncommand="sh"'},
                      {"op": "exec"}, {"op": "revoke", "cmd": "x"}, {"op": "stage", "pubkey": ed_pub(), "user": "root"}):
                st, js, _, _ = self.act_(**o)
                self.assertEqual(st, 400, (o, js))

    def test_bearer_only_cannot_change_keys(self):
        with mock.patch.object(term, "bridge", side_effect=AssertionError("must not call")):
            st = self.req("/api/vault/term/key", method="POST", headers=self.bearer(self.dev),
                          body={"term": {"op": "revoke"}})[0]
        self.assertIn(st, (400, 401, 403))

    def test_revoke_and_cancel(self):
        with mock.patch.object(term, "bridge", self.fake_bridge):
            self.act_(op="stage", pubkey=ed_pub())
            self.assertEqual(self.act_(op="cancel")[0], 200)
            self.assertFalse((term.term_dir() / "pending.pub").exists())
            self.assertEqual(self.act_(op="revoke")[0], 200)
        self.assertIn("term-key-revoke", self.calls)

    def test_bridge_missing_is_503_and_status_unavailable(self):
        with mock.patch.object(term, "bridge", side_effect=FileNotFoundError()):
            st, js, _, _ = self.act_(op="revoke")
            self.assertEqual((st, js["error"]), (503, "term_unavailable"))
            st, _, js, _ = self.req("/api/vault/term", headers=self.bearer(self.dev))
        self.assertEqual(st, 200); self.assertFalse(js["key"]["available"])

    # ---------------------------------------------------------------- queue
    def test_push_builds_command_from_template_only(self):
        it = term.push("oauth-approve", {"request": "a" * 32, "redirect_host": "chatgpt.com"}, "test")
        self.assertEqual(it["command"], "sudo python3 /opt/nullink-master/oauth_store.py approve " + "a" * 32)
        self.assertFalse(it["warning"])
        for bad in ({"request": "a" * 32 + "; rm -rf /", "redirect_host": "chatgpt.com"},
                    {"request": "a" * 32, "redirect_host": "x y"}, {"request": "a" * 32},
                    {"request": "a" * 32, "redirect_host": "chatgpt.com", "extra": "1"}):
            self.assertIsNone(term.push("oauth-approve", bad, "test"), bad)
        self.assertIsNone(term.push("shell", {"cmd": "id"}, "test"))
        w = term.push("oauth-approve", {"request": "b" * 32, "redirect_host": "evil.example"}, "test")
        self.assertTrue(w["warning"]); self.assertIn("not chatgpt.com", w["explanation"])

    def test_queue_lists_expired_with_refresh_then_prunes(self):
        now = time.time()
        term.push("oauth-approve", {"request": "c" * 32, "redirect_host": "chatgpt.com"}, "t", now=now - 700)
        term.push("oauth-approve", {"request": "d" * 32, "redirect_host": "chatgpt.com"}, "t", now=now)
        term.push("oauth-approve", {"request": "e" * 32, "redirect_host": "chatgpt.com"}, "t", now=now - 5000)
        st, _, js, _ = self.req("/api/vault/term/queue", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        q = js["queue"]
        self.assertEqual([i["command"][-32:] for i in q], ["d" * 32, "c" * 32])
        self.assertFalse(q[0]["expired"]); self.assertTrue(0 < q[0]["expires_in"] <= 600)
        self.assertTrue(q[1]["expired"]); self.assertIn("ChatGPT", q[1]["refresh"])

    def test_same_request_is_not_duplicated_and_cap(self):
        for _ in range(3):
            term.push("oauth-approve", {"request": "f" * 32, "redirect_host": "chatgpt.com"}, "t")
        self.assertEqual(len(term.queue_view()), 1)
        for i in range(30):
            term.push("oauth-approve", {"request": f"{i:032x}", "redirect_host": "chatgpt.com"}, "t")
        self.assertEqual(len(term.queue_view()), term.QUEUE_MAX)

    def test_dismiss(self):
        it = term.push("oauth-approve", {"request": "1" * 32, "redirect_host": "chatgpt.com"}, "t")
        st, _, js, _ = self.req("/api/vault/term/queue/dismiss", method="POST", headers=self.bearer(self.dev), body={"id": it["id"]})
        self.assertEqual(st, 200, js); self.assertEqual(js["queue"], [])
        self.assertEqual(self.req("/api/vault/term/queue/dismiss", method="POST", headers=self.bearer(self.dev),
                                  body={"id": "../x"})[0], 400)

    def test_oauth_alert_also_queues_the_approve_command(self):
        server._OAUTH_ALERTS.clear()
        with mock.patch.object(server, "_slack_dm_channel", return_value=None):
            st, _, _, _ = self.req("/api/admin/oauth-alert", "POST",
                                   {"kind": "approval", "request": "9" * 32, "redirect_host": "chatgpt.com"},
                                   host="127.0.0.1", xff=None, proto=None)
        self.assertEqual(st, 202)
        q = term.queue_view()
        self.assertEqual(q[0]["command"], "sudo python3 /opt/nullink-master/oauth_store.py approve " + "9" * 32)
        self.assertEqual(q[0]["source"], "oauth-gateway")
        server._OAUTH_ALERTS.clear()

    def test_admin_push_localhost_only_and_fixed_templates(self):
        st, _, js, _ = self.req("/api/admin/term-push", "POST", {"template": "oauth-approve",
                                "args": {"request": "2" * 32, "redirect_host": "chatgpt.com"}},
                                headers={"X-Forwarded-For": "1.2.3.4"}, host="127.0.0.1", xff=None, proto=None)
        self.assertEqual((st, js.get("error")), (403, "localhost_only"))
        st, _, js, _ = self.req("/api/admin/term-push", "POST", {"template": "raw", "args": {"command": "id"}},
                                host="127.0.0.1", xff=None, proto=None)
        self.assertEqual(st, 400)
        st, _, js, _ = self.req("/api/admin/term-push", "POST", {"template": "oauth-approve",
                                "args": {"request": "2" * 32, "redirect_host": "chatgpt.com"}, "source": "gw"},
                                host="127.0.0.1", xff=None, proto=None)
        self.assertEqual(st, 201, js)
        self.assertEqual(term.queue_view()[0]["source"], "local:gw")


class NulldoTermTests(TestCase):
    """deploy/nulldo/nulldo term-key-*: fixed line template, other lines kept byte for byte, no symlink following."""

    def setUp(self):
        self.n = n = load_script("deploy/nulldo/nulldo", "nulldo_term")
        d = Path(tempfile.mkdtemp())
        n.LOG = str(d / "nulldo.log")
        self.home = d / "home"; (self.home / ".ssh").mkdir(parents=True, mode=0o700)
        os.chmod(self.home, 0o750)
        n.TERM_PENDING = str(d / "pending.pub"); n.TERM_BACKUPS = str(d / "backups")
        self.pw = SimpleNamespace(pw_name="xcn5617", pw_dir=str(self.home), pw_uid=os.getuid(), pw_gid=os.getgid())
        p = mock.patch.object(n.pwd, "getpwnam", lambda name: self.pw if name == "xcn5617" else (_ for _ in ()).throw(KeyError(name)))
        p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(n.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="nullink")); p.start(); self.addCleanup(p.stop)
        self.ak = self.home / ".ssh" / "authorized_keys"
        self.existing = 'from="127.0.0.1,::1" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDHM8wzXi8lUGDOr48Hgu+q7QvkHCjU/1ExampleKeyXYZ nullink-terminal\n'
        self.ak.write_text(self.existing); os.chmod(self.ak, 0o600)

    def call(self, who, *argv):
        with mock.patch.object(self.n.os, "geteuid", return_value=0), mock.patch.object(self.n, "caller", return_value=who), \
                mock.patch.object(sys, "argv", ["nulldo", *argv]), \
                mock.patch("sys.stdout", new_callable=__import__("io").StringIO) as out, mock.patch("sys.stderr"):
            rc = self.n.main()
        return rc, out.getvalue()

    def stage(self, pub):
        Path(self.n.TERM_PENDING).write_text(pub + "\n")

    def test_add_keeps_other_lines_and_uses_template(self):
        pub = ed_pub(); self.stage(pub)
        rc, out = self.call("nullink", "term-key-add")
        self.assertEqual(rc, 0, out)
        lines = self.ak.read_text().splitlines()
        self.assertEqual(lines[0] + "\n", self.existing)
        self.assertRegex(lines[1], self.n.TERM_LINE_RE)
        self.assertTrue(lines[1].startswith('from="100.64.0.0/10",expiry-time="'))
        self.assertIn(pub.split()[1], lines[1])
        self.assertEqual(oct(self.ak.stat().st_mode & 0o777), "0o600")
        self.assertFalse(Path(self.n.TERM_PENDING).exists())
        self.assertEqual(len(os.listdir(self.n.TERM_BACKUPS)), 1)
        self.assertEqual(json.loads(out)["replaced"], 0)
        rc, out = self.call("nullink", "term-key-status")
        js = json.loads(out)
        self.assertEqual((rc, js["user"], len(js["keys"])), (0, "xcn5617", 1))

    def test_add_replaces_the_previous_console_key(self):
        self.stage(ed_pub()); self.call("nullink", "term-key-add")
        time.sleep(1.1)
        pub2 = ed_pub(); self.stage(pub2)
        rc, out = self.call("nullink", "term-key-add")
        self.assertEqual((rc, json.loads(out)["replaced"]), (0, 1))
        lines = self.ak.read_text().splitlines()
        self.assertEqual(len(lines), 2); self.assertIn(pub2.split()[1], lines[1])

    def test_revoke_removes_only_console_lines(self):
        self.stage(ed_pub()); self.call("nullink", "term-key-add")
        rc, out = self.call("nullink", "term-key-revoke")
        self.assertEqual((rc, json.loads(out)["removed"]), (0, 1))
        self.assertEqual(self.ak.read_text(), self.existing)

    def test_bad_pending_and_symlinks_refused(self):
        self.stage('ssh-ed25519 AAAA x\ncommand="sh"'); self.assertEqual(self.call("nullink", "term-key-add")[0], 2)
        self.stage("ssh-rsa AAAAB3NzaC1yc2E"); self.assertEqual(self.call("nullink", "term-key-add")[0], 2)
        self.assertEqual(self.ak.read_text(), self.existing)
        # authorized_keys as a symlink (e.g. to a root file) is never followed
        target = self.home / "elsewhere"; target.write_text("x\n")
        self.ak.unlink(); self.ak.symlink_to(target)
        self.stage(ed_pub())
        self.assertNotEqual(self.call("nullink", "term-key-add")[0], 0)
        self.assertEqual(target.read_text(), "x\n")

    def test_group_writable_ssh_dir_refused(self):
        os.chmod(self.home / ".ssh", 0o770)
        self.stage(ed_pub())
        self.assertEqual(self.call("nullink", "term-key-add")[0], 2)

    def test_callers(self):
        self.stage(ed_pub())
        self.assertEqual(self.call("nvoob", "term-key-add")[0], 126)
        self.assertEqual(self.call("jinx", "term-key-add")[0], 126)
        self.assertEqual(self.call("nullink", "term-key-add", "x")[0], 2)
        self.assertEqual(self.ak.read_text(), self.existing)


class BridgeTermTests(TestCase):
    def test_fixed_argv(self):
        b = load_script("deploy/nulldo-bridge/nulldo-bridge", "nulldo_bridge_term")
        calls = []
        def runner(argv, **kw):
            calls.append(argv)
            return SimpleNamespace(returncode=0, stdout='{"user": "xcn5617", "keys": []}')
        for op in ("term-key-status", "term-key-add", "term-key-revoke"):
            rep, follow = b.handle(json.dumps({"op": op, "request_id": "r"}).encode(), "nullink", runner)
            self.assertTrue(rep["accepted"]); self.assertIsNone(follow)
        self.assertEqual(calls, [["/usr/local/sbin/nulldo", "term-key-status"], ["/usr/local/sbin/nulldo", "term-key-add"],
                                 ["/usr/local/sbin/nulldo", "term-key-revoke"]])
        rep, _ = b.handle(json.dumps({"op": "term-key-add", "request_id": "r"}).encode(), "jinx", runner)
        self.assertEqual(rep["error"], "forbidden")
        rep, _ = b.handle(json.dumps({"op": "term-key-add-root"}).encode(), "nullink", runner)
        self.assertEqual(rep["error"], "unknown_op")
