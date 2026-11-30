"""NullVault 0.11.0 reboot quick actions (John 2026-11-30 10:06 AM ET "Low reboot, Medium reboot, Hard reboot";
10:07 AM: server-side allowlisted, flags from the server, nothing hardcoded in the app).

Server: off by default (not in any allowlist; prod allowlist unchanged), listed with flags only when allowlisted,
fingerprint-signed run (purpose "action") like every other action, a fixed verb to the root helper socket (never a
command line), "needs_privilege" when the helper is absent, persisted cooldown (Hard 30 min), audit + chained log for
request/result/refusal. Bridge (deploy/nulldo-bridge): peer must be nullink, fixed ops. nulldo reboot-*: shared
root-side cooldown, one Medium list (incl. nullmail; excludes the DeepSeek bridge, the admin/recovery plane, the mail
delivery plane and the watchdog/sysrq pieces), docker restart only with the Redroid cap kept, Nullink restarts last,
and the watchdog's `nulldo restart` path unchanged."""
import importlib.machinery
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path
from unittest import mock, TestCase

import nullvault
import nullvault_actions as act
import nullvault_ext as ext
import server
from tests.test_nullvault_stage3 import S3Base

ROOT = Path(__file__).resolve().parents[1]
POWER = ["power-low", "power-medium", "power-hard"]


def load_script(rel, name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / rel))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


class PowerServerTests(S3Base):
    flags = {"NULLVAULT_ACTIONS": "1", "NULLVAULT_ACTIONS_ALLOW": "nullink-health,nullink-status"}

    def setUp(self):
        super().setUp()
        act.limits = ext.RateLimit()
        server.VAULT_AUDIT_FILE.unlink(missing_ok=True)
        (nullvault.nv_dir() / act.POWER_STATE).unlink(missing_ok=True)

    def allow(self, v):
        os.environ["NULLVAULT_ACTIONS_ALLOW"] = v

    def listing(self):
        st, _, js, _ = self.req("/api/vault/actions", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        return js

    def run_action(self, name):
        return self.signed_call(self.dev, "/api/vault/actions/run", "action", extra={"action": {"name": name}})

    def log_rows(self):
        f = nullvault.nv_dir() / act.LOG
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    def audit(self):
        f = server.VAULT_AUDIT_FILE
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    # --- off by default
    def test_off_by_default_prod_allowlist_has_no_power(self):
        self.assertEqual([c["id"] for c in self.listing()["actions"]], ["nullink-health", "nullink-status"])
        with mock.patch.object(act, "power_request", side_effect=AssertionError("must not run")):
            for n in POWER:
                st, js, _, _ = self.run_action(n)
                self.assertEqual((st, js["error"]), (403, "action_not_allowed"))

    def test_flag_off_hides_everything(self):
        os.environ.pop("NULLVAULT_ACTIONS", None)
        self.allow(",".join(POWER))
        self.assertEqual(self.req("/api/vault/actions", headers=self.bearer(self.dev))[0], 404)

    # --- listing carries the flags the app renders
    def test_listing_flags(self):
        self.allow(",".join(POWER))
        cs = {c["id"]: c for c in self.listing()["actions"]}
        self.assertEqual(list(cs), POWER)
        for c in cs.values():
            self.assertTrue(c["destructive"] and c["requires_confirm"] and c["requires_biometric"])
            self.assertEqual(c["group"], "Reboot")
            self.assertGreater(c["expected_downtime_s"], 0)
            self.assertGreaterEqual(c["reboot_window_s"], c["expected_downtime_s"])
            self.assertNotIn("verb", c); self.assertNotIn("argv", c)
        self.assertEqual(cs["power-hard"]["danger"], "high")
        self.assertEqual({cs["power-low"]["danger"], cs["power-medium"]["danger"]}, {"medium"})
        self.assertEqual(cs["power-hard"]["cooldown_s"], 1800)
        self.assertIn("HARD REBOOT", cs["power-hard"]["confirm"])
        self.assertIn("DeepSeek bridge is left alone", cs["power-medium"]["confirm"])
        self.assertEqual([c["label"] for c in cs.values()], ["Low reboot", "Medium reboot", "Hard reboot"])

    def test_existing_commands_get_safe_flags(self):
        for c in self.listing()["actions"]:
            self.assertFalse(c["destructive"]); self.assertEqual(c["danger"], "none")
            self.assertEqual((c["reboot_window_s"], c["cooldown_s"]), (0, 0))

    # --- run
    def test_accepted_run_sends_fixed_verb_and_logs(self):
        self.allow("power-low")
        with mock.patch.object(act, "power_request", return_value=(0, "low reboot accepted")) as pr:
            st, js, _, _ = self.run_action("power-low")
        self.assertEqual(st, 200, js)
        self.assertEqual((js["ok"], js["result"], js["reboot_window_s"], js["expected_downtime_s"]), (True, "accepted", 180, 60))
        verb, rid, dev, _t = pr.call_args[0]
        self.assertEqual((verb, rid, dev), ("low", js["request_id"], self.dev["js"]["device_id"]))
        ev = [(r["event"], r.get("result")) for r in self.log_rows() if r["action"] == "power-low"]
        self.assertEqual(ev, [("run", None), ("result", "accepted")])
        self.assertTrue(ext.chain_verify(act.LOG)[0])
        self.assertTrue(any(a.get("event") == "device_action" and a.get("action") == "power-low" and a.get("result") == "accepted"
                            for a in self.audit()))

    def test_unsigned_or_bearer_only_refused(self):
        self.allow("power-hard")
        with mock.patch.object(act, "power_request", side_effect=AssertionError("must not run")):
            st, _, _, _ = self.req("/api/vault/actions/run", method="POST", headers=self.bearer(self.dev),
                                   body={"action": {"name": "power-hard"}})
        self.assertIn(st, (400, 401, 403))

    def test_helper_missing_is_needs_privilege_and_no_cooldown(self):
        self.allow("power-low")
        os.environ["NULLVAULT_BRIDGE_SOCKET"] = str(Path(tempfile.mkdtemp()) / "none.sock")
        self.addCleanup(os.environ.pop, "NULLVAULT_BRIDGE_SOCKET", None)
        st, js, _, _ = self.run_action("power-low")
        self.assertEqual((st, js["ok"], js["result"], js["reboot_window_s"]), (200, False, "needs_privilege", 0))
        self.assertEqual(act.cooldown_left("power-low"), 0)

    def test_hard_cooldown_persists_and_is_logged(self):
        self.allow("power-hard")
        with mock.patch.object(act, "power_request", return_value=(0, "ok")):
            self.assertEqual(self.run_action("power-hard")[0], 200)
        act.limits = ext.RateLimit()          # a Nullink restart resets the in-memory limiter...
        with mock.patch.object(act, "power_request", side_effect=AssertionError("must not run")):
            st, js, _, _ = self.run_action("power-hard")
        self.assertEqual((st, js["error"]), (429, "cooldown"))   # ...but the persisted cooldown still holds
        self.assertGreater(js["retry_after_s"], 1700)
        self.assertTrue(any(r["event"] == "refused" and r["reason"] == "cooldown" for r in self.log_rows()))
        with mock.patch("time.time", return_value=__import__("time").time() + 1801):
            self.assertEqual(act.cooldown_left("power-hard"), 0)

    def test_helper_refusal_maps_to_cooldown_or_failed(self):
        self.allow("power-medium")
        with mock.patch.object(act, "power_request", return_value=(75, "cooldown")):
            st, js, _, _ = self.run_action("power-medium")
        self.assertEqual((js["ok"], js["result"]), (False, "cooldown"))
        self.assertEqual(act.cooldown_left("power-medium"), 0)

    def test_power_request_speaks_one_json_line(self):
        d = tempfile.mkdtemp(); path = os.path.join(d, "p.sock")
        srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1)
        got = {}

        def serve():
            c, _ = srv.accept()
            got["req"] = json.loads(c.recv(4096).decode())
            c.sendall(b'{"accepted": true, "message": "medium reboot accepted"}\n'); c.close()
        t = threading.Thread(target=serve); t.start()
        os.environ["NULLVAULT_BRIDGE_SOCKET"] = path
        self.addCleanup(os.environ.pop, "NULLVAULT_BRIDGE_SOCKET", None)
        rc, out = act.power_request("medium", "rid1", "dev1")
        t.join(5); srv.close()
        self.assertEqual((rc, out), (0, "medium reboot accepted"))
        self.assertEqual(got["req"], {"op": "reboot-medium", "request_id": "rid1", "device": "dev1"})


class Proc:
    def __init__(self, rc, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class BridgeTests(TestCase):
    """deploy/nulldo-bridge: fixed ops -> fixed nulldo argv; the reboot plan itself is only in nulldo."""
    def test_socket_unit_modes(self):
        # 2026-11-30 install: systemd made /run/nulldo-bridge root:root, so 0750 locked nullink out of its own socket
        u = (ROOT / "deploy/nulldo-bridge/nulldo-bridge.socket").read_text()
        for line in ("SocketUser=root", "SocketGroup=nullink", "SocketMode=0660", "DirectoryMode=0755", "Accept=yes"):
            self.assertIn("\n" + line + "\n", u)


    def setUp(self):
        self.b = load_script("deploy/nulldo-bridge/nulldo-bridge", "nulldo_bridge")
        self.calls = []

    def runner(self, rc_check=0, out_check="ready"):
        def run(argv, **kw):
            self.calls.append(argv)
            return Proc(rc_check, out_check) if argv[-1] == "check" else Proc(0, '{"ok": true}')
        return run

    def test_only_nullink_peer(self):
        for u in (None, "root", "morc", "nvoob"):
            self.assertEqual(self.b.handle(b'{"op":"reboot-low"}', u, self.runner())[0]["error"], "forbidden")
        self.assertEqual(self.calls, [])

    def test_fixed_ops_strict_shape(self):
        for raw in (b'{"op":"reboot-low; reboot"}', b'{"op":"restart"}', b'{"op":"journal"}', b'nope',
                    b'{"op":"reboot-low","argv":["x"]}', b'[]', b'{"op":"oob-key-add-root"}'):
            self.assertFalse(self.b.handle(raw, "nullink", self.runner())[0]["accepted"], raw)
        self.assertEqual(self.calls, [])

    def test_reboot_checks_shared_cooldown_then_follows_up(self):
        for tier in ("low", "medium", "hard"):
            self.calls = []
            rep, follow = self.b.handle(json.dumps({"op": "reboot-" + tier, "request_id": "r"}).encode(), "nullink", self.runner())
            self.assertTrue(rep["accepted"])
            self.assertEqual(self.calls, [["/usr/local/sbin/nulldo", "reboot-" + tier, "check"]])
            self.assertEqual(follow, ["reboot-" + tier])

    def test_cooldown_reply(self):
        rep, follow = self.b.handle(b'{"op":"reboot-hard"}', "nullink", self.runner(4, "cooldown retry_after=1234"))
        self.assertEqual((rep, follow), ({"accepted": False, "error": "cooldown", "retry_after_s": 1234}, None))

    def test_key_ops(self):
        rep, follow = self.b.handle(b'{"op":"oob-key-add-medium"}', "nullink", self.runner())
        self.assertEqual(self.calls, [["/usr/local/sbin/nulldo", "oob-key-add", "medium"]])
        self.assertTrue(rep["accepted"]); self.assertIsNone(follow); self.assertEqual(rep["result"], {"ok": True})

    def test_units_shape(self):
        sock = (ROOT / "deploy/nulldo-bridge/nulldo-bridge.socket").read_text()
        for line in ("ListenStream=/run/nulldo-bridge/bridge.sock", "SocketUser=root", "SocketGroup=nullink",
                     "SocketMode=0660", "Accept=yes"):
            self.assertIn(line, sock)
        svc = (ROOT / "deploy/nulldo-bridge/nulldo-bridge@.service").read_text()
        for line in ("ExecStart=/usr/local/sbin/nulldo-bridge", "StandardInput=socket", "NoNewPrivileges=yes",
                     "ProtectSystem=strict"):
            self.assertIn(line, svc)
        self.assertEqual(act.BRIDGE_SOCKET_DEFAULT, "/run/nulldo-bridge/bridge.sock")


ED_PUB = "AAAAC3NzaC1lZDI1NTE5AAAA" + "B" * 43  # 51-byte ed25519 blob shape


def ed_pub():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    k = Ed25519PrivateKey.generate().public_key()
    return k.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


class NulldoTests(TestCase):
    """deploy/nulldo/nulldo: callers, the shared reboot tiers (one Medium list), and the direct-SSH key ops."""

    def setUp(self):
        self.n = n = load_script("deploy/nulldo/nulldo", "nulldo_new")
        d = Path(tempfile.mkdtemp())
        n.LOG = str(d / "nulldo.log"); n.REBOOT_STATE = str(d / "nulldo" / "reboot.json")
        (d / "ssh").mkdir(); (d / "etc").mkdir(); (d / "oob").mkdir()
        n.OOB_KEYS = str(d / "ssh" / "authorized_keys"); n.GEN_FILE = str(d / "etc" / "generations.json")
        n.REVOKED = str(d / "etc" / "revoked.json"); n.STAGED = str(d / "etc" / "staged.json"); n.PENDING = str(d / "oob" / "pending-{action}.pub")
        self.d = d
        self.ran = []
        n.run = lambda argv, timeout=60: (self.ran.append(argv), (0, "", ""))[1]
        n.health = lambda: (200, "ok")
        p = mock.patch.object(n.time, "sleep", lambda s: None); p.start(); self.addCleanup(p.stop)

    def call(self, who, *argv):
        env = {"SUDO_USER": who} if who != "root" else {}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(self.n.os, "geteuid", return_value=0), \
                mock.patch.object(self.n, "caller", return_value=who), \
                mock.patch.object(sys, "argv", ["nulldo", *argv]), mock.patch("sys.stdout", new_callable=__import__("io").StringIO) as out, \
                mock.patch("sys.stderr"):
            if who == "root":
                os.environ.pop("SUDO_USER", None)
            rc = self.n.main()
        return rc, out.getvalue()

    def test_prod_copy_is_the_audited_one(self):
        import hashlib
        self.assertEqual(hashlib.sha256((ROOT / "deploy/nulldo/nulldo.prod-b245923d").read_bytes()).hexdigest(),
                         "b245923dd7614327c73e1eb34b19dbaf5f54895d088fbad122ce2a9923e87216")

    def test_nvoob_may_only_reboot(self):
        for a in ("restart", "status", "journal", "health", "cred-check", "actions", "oob-key-add", "oob-key-status"):
            self.assertEqual(self.call("nvoob", a)[0], 126, a)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.call("morc", "reboot-low")[0], 126)

    def test_low_is_restart_and_cooldown_is_shared(self):
        rc, out = self.call("nvoob", "reboot-low")
        self.assertEqual(rc, 0); self.assertEqual(self.ran, [["/usr/bin/systemctl", "restart", "nullink.service"]])
        self.ran = []
        rc, out = self.call("root", "reboot-low", "check")          # the bridge (root) sees the SSH run's cooldown
        self.assertEqual(rc, 4); self.assertRegex(out, r"cooldown retry_after=1[0-2][0-9]")
        self.assertEqual(self.call("nullink", "reboot-low")[0], 4); self.assertEqual(self.ran, [])

    def test_check_does_not_take_the_slot(self):
        self.assertEqual(self.call("root", "reboot-hard", "check"), (0, "ready\n"))
        self.assertEqual(self.call("root", "reboot-hard", "check")[0], 0)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.call("nvoob", "reboot-hard", "now")[0], 2)

    def test_medium_plan_one_list(self):
        self.assertEqual(self.call("root", "reboot-medium")[0], 0)
        units = [a[-1] for a in self.ran]
        self.assertEqual(units[:len(self.n.MEDIUM_UNITS)], self.n.MEDIUM_UNITS)
        self.assertEqual(self.ran[-1], ["/usr/bin/systemctl", "restart", "nullink.service"])   # Nullink last
        self.assertIn(["/usr/bin/docker", "restart", "-t", "30", "nullink-redroid"], self.ran)
        for never in ("nullink-deepseek-bridge.service", "nullink-master-gateway.service", "nullink-master-worker.service",
                      "nullink-oauth-gateway.service", "nullink-recovery-broker.service", "nullink-recovery-web.service",
                      "nullink-ssh.service", "nullink-deploy-hook.service", "caddy.service", "tailscaled.service",
                      "nullmail-control.service", "nullmail-submission.service", "nullmail-google-proxy.service",
                      "postfix.service", "nullink-watchdog.service", "nullink-watchdog.timer", "sysrq-lock.service",
                      "sysrq-lock.timer"):
            self.assertNotIn(never, units)
        self.assertEqual(self.n.MEDIUM_UNITS, [
            "nullink-slack-events.service", "nullink-chatgpt-bridge.service", "chatgpt-end-watch.service",
            "chatgpt-end-watch-control.service", "nullink-inbox-wake.service", "nullink-a2a.service", "nullink-mcp.service",
            "nullink-replit.service", "nullink-rt.service", "nullmail.service"])
        flat = " ".join(" ".join(a) for a in self.ran)
        self.assertNotIn("compose", flat); self.assertNotIn("docker update", flat); self.assertNotIn("sysrq", flat)

    def test_redroid_cap_kept_and_reapplied_if_it_drifted(self):
        caps = {"nullink-redroid": ["800000000 256", "0 0"], "nullink-ws-scrcpy": ["0 0", "0 0"]}
        def run(argv, timeout=60):
            self.ran.append(argv)
            if argv[1] == "inspect":
                return 0, caps[argv[-1]].pop(0) + "\n", ""
            return 0, "", ""
        self.n.run = run
        self.assertEqual(self.call("root", "reboot-medium")[0], 3)            # reported, not silent
        self.assertIn(["/usr/bin/docker", "update", "--cpus=0.8", "--cpu-shares=256", "nullink-redroid"], self.ran)
        self.assertFalse(any(a[1] == "update" and a[-1] == "nullink-ws-scrcpy" for a in self.ran))
        # unchanged cap: no update, rc 0
        self.ran = []; caps["nullink-redroid"] = ["800000000 256", "800000000 256"]; caps["nullink-ws-scrcpy"] = ["0 0", "0 0"]
        self.n.REBOOT_STATE = str(self.d / "nulldo" / "reboot2.json")
        self.assertEqual(self.call("root", "reboot-medium")[0], 0)
        self.assertFalse(any(a[1] == "update" for a in self.ran))

    def test_watchdog_restart_path_unchanged(self):
        # nullink-watchdog (root, no sudo) runs `nulldo restart`; it must not be touched by the reboot-tier cooldown
        self.assertEqual(self.call("nvoob", "reboot-low")[0], 0)
        self.ran = []
        self.assertEqual(self.call("root", "restart")[0], 0)
        self.assertEqual(self.ran, [["/usr/bin/systemctl", "restart", "nullink.service"]])
        self.assertEqual(self.call("root", "restart")[0], 0)

    def test_hard_schedules_reboot(self):
        self.assertEqual(self.call("nvoob", "reboot-hard")[0], 0)
        self.assertEqual(self.ran[0][:2], ["/usr/bin/systemd-run", "--on-active=5"])
        self.assertEqual(self.ran[0][-2:], ["/usr/bin/systemctl", "reboot"])

    # ---- direct-SSH keys
    def stage(self, action, text):
        Path(self.n.PENDING.format(action=action)).write_text(text)

    def keys(self):
        return Path(self.n.OOB_KEYS).read_text().splitlines()

    def test_add_builds_the_line_from_the_fixed_template(self):
        pub = ed_pub(); self.stage("low", pub + "\n")
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            rc, out = self.call("nullink", "oob-key-add", "low")
        self.assertEqual(rc, 0, out)
        [line] = self.keys()
        self.assertTrue(line.startswith('restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,'
                                        'from="100.64.0.0/10",expiry-time="'))
        self.assertIn('command="/usr/local/sbin/nvoob-action low 1" ' + pub + " nullvault-oob-low-g1", line)
        self.assertEqual(json.loads(Path(self.n.GEN_FILE).read_text())["low"], 1)
        self.assertFalse(Path(self.n.PENDING.format(action="low")).exists())
        self.assertEqual(json.loads(out)["gen"], 1)

    def test_add_rejects_injection(self):
        pub = ed_pub()
        bad = [pub + ' x\nrestrict,command="sh" ' + pub, 'command="/bin/sh" ' + pub, pub.replace("ssh-ed25519", "ssh-rsa"),
               "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + "A" * 10, pub + " comment"]
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            for b in bad:
                self.stage("hard", b)
                self.assertEqual(self.call("nullink", "oob-key-add", "hard")[0], 2, b)
        self.assertFalse(Path(self.n.OOB_KEYS).exists())

    def test_symlinked_pending_refused(self):
        target = self.d / "evil"; target.write_text(ed_pub())
        os.symlink(target, self.n.PENDING.format(action="low"))
        self.assertEqual(self.call("nullink", "oob-key-add", "low")[0], 1)

    def two_phase(self):
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            for _ in range(2):
                self.stage("medium", ed_pub()); self.assertEqual(self.call("nullink", "oob-key-add", "medium")[0], 0)

    def test_rotation_retire(self):
        self.two_phase()
        self.assertEqual(len(self.keys()), 2)                     # both work during the overlap (old = stale, 75)
        self.assertEqual(json.loads(Path(self.n.GEN_FILE).read_text())["medium"], 2)
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            self.stage("medium", ed_pub())
            self.assertEqual(self.call("nullink", "oob-key-add", "medium")[0], 2)   # no third while rotating
        self.assertEqual(self.call("root", "oob-key-retire", "medium")[0], 0)
        [line] = self.keys(); self.assertIn("nvoob-action medium 2", line)
        self.assertEqual(json.loads(Path(self.n.REVOKED).read_text())["medium"], [1])

    def test_rotation_rollback(self):
        self.two_phase()
        self.assertEqual(self.call("root", "oob-key-rollback", "medium")[0], 0)
        [line] = self.keys(); self.assertIn("nvoob-action medium 1", line)
        self.assertEqual(json.loads(Path(self.n.GEN_FILE).read_text())["medium"], 1)
        self.assertEqual(json.loads(Path(self.n.REVOKED).read_text())["medium"], [2])
        self.assertEqual(self.call("root", "oob-key-rollback", "medium")[0], 2)

    def add(self, action):
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            self.stage(action, ed_pub()); rc, out = self.call("nullink", "oob-key-add", action)
        self.assertEqual(rc, 0, out)
        return json.loads(out)["gen"]

    def gens(self):
        return json.loads(Path(self.n.GEN_FILE).read_text())

    def test_first_enrolment_rollback_leaves_no_key(self):
        # 2026-11-30 phone test: a failed first-enrolment probe could not be rolled back (rc 2), so the server kept a
        # key the phone had already dropped (low g3, medium g1, hard g1 on prod).
        self.assertEqual(self.add("low"), 1)
        rc, out = self.call("nullink", "oob-key-rollback", "low")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.keys(), [])
        self.assertEqual(self.gens()["low"], 0)
        self.assertEqual(json.loads(Path(self.n.REVOKED).read_text())["low"], [1])
        self.assertEqual(json.loads(Path(self.n.STAGED).read_text())["low"], 0)
        self.assertEqual(self.add("low"), 2)                       # never reuses the rolled-back generation

    def test_first_enrolment_confirm_then_never_rolled_back(self):
        self.add("hard")
        rc, out = self.call("nullink", "oob-key-retire", "hard")
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["retired"], [])
        self.assertEqual(len(self.keys()), 1)
        self.assertEqual(self.call("nullink", "oob-key-rollback", "hard")[0], 2)   # confirmed: rollback refused
        self.assertEqual(len(self.keys()), 1)
        self.assertEqual(self.call("nullink", "oob-key-retire", "hard")[0], 2)     # nothing left to confirm

    def test_rollback_after_confirmed_rotation_keeps_the_old_key(self):
        self.add("medium"); self.call("nullink", "oob-key-retire", "medium")
        self.assertEqual(self.add("medium"), 2)
        self.assertEqual(self.call("nullink", "oob-key-rollback", "medium")[0], 0)
        [line] = self.keys(); self.assertIn("nvoob-action medium 1", line)
        self.assertEqual(self.gens()["medium"], 1)
        self.assertEqual(self.call("nullink", "oob-key-rollback", "medium")[0], 2)  # g1 is confirmed

    def test_legacy_unstaged_key_needs_revoke(self):
        # prod state written before staged.json existed: rollback refuses, revoke cleans it up
        self.add("low"); Path(self.n.STAGED).unlink()
        self.assertEqual(self.call("nullink", "oob-key-rollback", "low")[0], 2)
        self.assertEqual(self.call("nullink", "oob-key-revoke", "low")[0], 0)
        self.assertEqual((self.keys(), self.gens()["low"]), ([], 0))

    def test_status_reports_staged(self):
        self.add("low")
        js = json.loads(self.call("nullink", "oob-key-status")[1])
        self.assertEqual(js["staged"], {"low": 1, "medium": 0, "hard": 0})

    def test_revoke_one_action_only(self):
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            for a in ("low", "hard"):
                self.stage(a, ed_pub()); self.call("nullink", "oob-key-add", a)
        self.assertEqual(self.call("root", "oob-key-revoke", "hard")[0], 0)
        [line] = self.keys(); self.assertIn("nvoob-action low 1", line)
        g = json.loads(Path(self.n.GEN_FILE).read_text()); self.assertEqual((g["low"], g["hard"]), (1, 0))
        # a later re-enroll never reuses a revoked generation
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            self.stage("hard", ed_pub()); self.assertEqual(json.loads(self.call("nullink", "oob-key-add", "hard")[1])["gen"], 2)

    def test_status_is_public_data(self):
        with mock.patch.object(self.n.pwd, "getpwuid", return_value=mock.Mock(pw_name="nullink")):
            self.stage("low", ed_pub()); self.call("nullink", "oob-key-add", "low")
        rc, out = self.call("nullink", "oob-key-status")
        js = json.loads(out)
        self.assertEqual(js["generations"], {"low": 1, "medium": 0, "hard": 0})
        self.assertRegex(js["keys"][0]["fingerprint"], r"^SHA256:[A-Za-z0-9+/]{43}$")
        self.assertEqual(js["from"], "100.64.0.0/10")
