"""NullVault 0.12.0 direct-SSH fallback (John 2026-11-30 10:27 AM ET): one Ed25519 key per action forced to that action,
from the whole tailnet, nulldo reboot-* shared with the quick actions, two-phase rotation with the server as the
source of truth, replay guard, exit codes for refresh + retry-once. Includes visudo -c on the sudoers drop-in and a
real-sshd end-to-end run of the exact authorized_keys line nulldo builds (skipped when sshd is not installed)."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock, TestCase

import nullvault
import nullvault_ext as ext
import nullvault_oob as oob
import server
from tests.test_nullvault_stage3 import S3Base
from tests.test_nullvault_power import ed_pub, load_script

ROOT = Path(__file__).resolve().parents[1]
DISPATCHER = "deploy/nvoob/nvoob-action"


class DispatcherTests(TestCase):
    def setUp(self):
        self.m = m = load_script(DISPATCHER, "nvoob_action")
        d = Path(tempfile.mkdtemp())
        m.STATE = str(d / "state"); os.makedirs(m.STATE)
        m.GEN_FILE = str(d / "generations.json"); m.REVOKED = str(d / "revoked.json")
        Path(m.GEN_FILE).write_text('{"low": 2, "medium": 1, "hard": 0}')
        Path(m.REVOKED).write_text('{"low": [], "medium": [], "hard": [3]}')
        self.ran = []
        m.nulldo = lambda verb: (self.ran.append(verb), (0, "restarted; health 200"))[1]
        self.now = 1_800_000_000

    def run_(self, argv, oc, now=None):
        return self.m.decide(argv, oc, self.now if now is None else now)[0]

    def cmd(self, ts=None, nonce="n" * 22, stale=False):
        return f"run {self.now if ts is None else ts} {nonce}" + (" accept-stale" if stale else "")

    def test_ok_runs_the_forced_action_only(self):
        self.assertEqual(self.run_(["low", "2"], self.cmd()), "OK")
        self.assertEqual(self.ran, ["reboot-low"])
        self.assertEqual(self.m.EXIT["OK"], 0)

    def test_probe_never_acts(self):
        code, msg, _ = self.m.decide(["low", "2"], "probe", self.now)
        self.assertEqual(code, "PROBE_OK"); self.assertIn("gen=2 current=2", msg); self.assertEqual(self.ran, [])

    def test_window_edges(self):
        self.assertEqual(self.run_(["low", "2"], self.cmd(self.now - 120, "a" * 22)), "OK")
        self.assertEqual(self.run_(["low", "2"], self.cmd(self.now + 120, "b" * 22)), "OK")
        code, msg, _ = self.m.decide(["low", "2"], self.cmd(self.now - 121, "c" * 22), self.now)
        self.assertEqual(code, "EXPIRED"); self.assertIn(f"server_time={self.now}", msg)
        self.assertEqual(self.run_(["low", "2"], self.cmd(self.now + 121, "d" * 22)), "EXPIRED")

    def test_nonce_replay_is_expired(self):
        self.assertEqual(self.run_(["low", "2"], self.cmd()), "OK")
        code, msg, _ = self.m.decide(["low", "2"], self.cmd(), self.now + 1)
        self.assertEqual((code, "nonce_reused" in msg), ("EXPIRED", True))
        self.assertEqual(self.ran, ["reboot-low"])

    def test_stale_then_accept_stale(self):
        Path(self.m.GEN_FILE).write_text('{"low": 3, "medium": 1, "hard": 0}')
        code, msg, _ = self.m.decide(["low", "2"], self.cmd(), self.now)
        self.assertEqual(code, "STALE_KEY_REFRESHABLE"); self.assertIn("current_gen=3", msg); self.assertEqual(self.ran, [])
        self.assertEqual(self.m.EXIT[code], 75)
        self.assertEqual(self.run_(["low", "2"], self.cmd(nonce="s" * 22, stale=True)), "OK")

    def test_refused_cases(self):
        self.assertEqual(self.run_(["hard", "3"], self.cmd()), "REFUSED")          # revoked
        self.assertEqual(self.run_(["hard", "1"], self.cmd()), "REFUSED")          # current 0
        self.assertEqual(self.run_(["medium", "2"], self.cmd()), "REFUSED")        # gen > current
        for argv in (["reboot", "1"], ["low"], ["low", "0"], ["low", "1; id"], ["low", "1", "x"]):
            self.assertEqual(self.run_(argv, self.cmd()), "REFUSED", argv)
        self.assertEqual(self.m.EXIT["REFUSED"], 77); self.assertEqual(self.ran, [])

    def test_bad_requests_and_injection(self):
        for oc in ("", "run", "run 1 x; reboot", f"run {self.now} short", f"run {self.now} {'n'*22}; reboot",
                   f"run {self.now} {'n'*22} accept-stale extra", "medium", "probe; id", "$(reboot)", "run\n" + str(self.now)):
            self.assertEqual(self.run_(["low", "2"], oc), "BAD_REQUEST", oc)
        self.assertEqual(self.ran, [])

    def test_busy_from_shared_cooldown_and_failure(self):
        self.m.nulldo = lambda verb: (4, "cooldown retry_after=95")
        code, msg, _ = self.m.decide(["low", "2"], self.cmd(), self.now)
        self.assertEqual((code, msg), ("BUSY", "retry_after=95")); self.assertEqual(self.m.EXIT["BUSY"], 69)
        self.m.nulldo = lambda verb: (3, "restarted; health NOT ok")
        self.assertEqual(self.run_(["low", "2"], self.cmd(nonce="f" * 22)), "ACTION_FAILED")

    def test_main_prints_and_exits_with_code_and_audits(self):
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "probe", "SSH_CONNECTION": "100.110.227.41 5 6 22"}), \
                mock.patch.object(sys, "argv", ["nvoob-action", "low", "2"]), mock.patch("sys.stdout") as out:
            with self.assertRaises(SystemExit) as e:
                self.m.main()
        self.assertEqual(e.exception.code, 10)
        row = json.loads(Path(self.m.STATE, "audit.jsonl").read_text().splitlines()[-1])
        self.assertEqual((row["result"], row["peer"], row["action"]), ("PROBE_OK", "100.110.227.41", "low"))

    def test_action_map_is_the_shared_nulldo_verbs(self):
        n = load_script("deploy/nulldo/nulldo", "nulldo_for_oob")
        self.assertEqual(set(self.m.ACTIONS.values()), n.CALLER_ACTIONS["nvoob"])
        for v in self.m.ACTIONS.values():
            self.assertIn(v, n.ACTIONS)


class SudoersTests(TestCase):
    path = ROOT / "deploy/nvoob/nullvault-oob.sudoers"

    @unittest.skipUnless(os.path.exists("/usr/sbin/visudo"), "visudo not installed")
    def test_visudo_parses(self):
        r = subprocess.run(["/usr/sbin/visudo", "-c", "-f", str(self.path)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("parsed OK", r.stdout)

    def test_exactly_three_commands_no_args(self):
        rules = [l for l in self.path.read_text().splitlines() if l and not l.startswith("#") and not l.startswith("Defaults")]
        self.assertEqual(rules, ['nvoob ALL=(root) NOPASSWD: /usr/local/sbin/nulldo reboot-low "", '
                                 '/usr/local/sbin/nulldo reboot-medium "", /usr/local/sbin/nulldo reboot-hard ""'])
        self.assertNotIn("ALL)", self.path.read_text().replace("(root)", ""))

    def test_only_settings_sudo_rs_knows(self):
        # prod is sudo-rs 0.2.13 (2026-11-30 dry run): "unknown setting: 'requiretty'" makes the whole file invalid
        d = [l for l in self.path.read_text().splitlines() if l.startswith("Defaults")]
        self.assertEqual(d, ["Defaults:nvoob env_reset, !lecture"])


class SetupScriptTests(TestCase):
    # Paths the setup script writes when run with --apply, plus the system sshd config it must never touch.
    WATCHED = ("/usr/local/sbin/nulldo", "/usr/local/sbin/nvoob-action", "/etc/sudoers.d/nullvault-oob",
               "/etc/nullvault-oob", "/var/lib/nvoob", "/var/lib/nulldo", "/var/backups/nullvault-oob",
               "/opt/nullink/data/nullvault/oob", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d")

    @staticmethod
    def _state(path):
        """Existence, type, mode, owner and mtime of a path and (for a directory) its entries; never file contents."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except PermissionError:
            return "unreadable"
        me = (st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns)
        if os.path.isdir(path) and not os.path.islink(path):
            try:
                return (me, {n: SetupScriptTests._state(os.path.join(path, n)) for n in sorted(os.listdir(path))})
            except PermissionError:
                return (me, "unreadable")
        return me

    def _snapshot(self):
        snap = {p: self._state(p) for p in self.WATCHED}
        snap["user:nvoob"] = subprocess.run(["id", "nvoob"], capture_output=True).returncode == 0
        return snap

    def test_dry_run_changes_nothing_and_never_touches_sshd(self):
        s = ROOT / "deploy/nvoob/setup-nvoob.sh"
        before = self._snapshot()
        r = subprocess.run(["bash", str(s)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The dry run must print its plan. useradd is only planned when the nvoob user does not exist yet
        # (the script is idempotent), so expect it only on hosts without that user, e.g. not on the VPS.
        if before["user:nvoob"]:
            self.assertNotIn("+ useradd --system --home-dir /var/lib/nvoob", r.stdout)
        else:
            self.assertIn("+ useradd --system --home-dir /var/lib/nvoob", r.stdout)
        self.assertIn("+ install -o root -g root -m 0440", r.stdout)
        # ...and it must not have carried any of that plan out, nor changed the sshd config.
        self.assertEqual(self._snapshot(), before, "dry run changed something on this host")
        text = "\n".join(l for l in s.read_text().splitlines() if not l.lstrip().startswith("#"))
        for never in ("sshd_config", "iptables", "nft ", "systemctl restart", "passwd ", "ufw"):
            self.assertNotIn(never, text)


class OobRouteTests(S3Base):
    flags = {"NULLVAULT_OOB": "1"}

    def setUp(self):
        super().setUp()
        oob.limits = ext.RateLimit()
        self.calls = []
        self.gens = {"low": 0, "medium": 0, "hard": 0}

    def fake_bridge(self, op, device=""):
        self.calls.append(op)
        if op == "oob-key-status":
            return {"accepted": True, "result": {"generations": dict(self.gens), "keys": [], "from": "100.64.0.0/10"}}
        if op.startswith("oob-key-add-"):
            a = op.rsplit("-", 1)[1]; self.gens[a] += 1
            return {"accepted": True, "rc": 0, "result": {"action": a, "gen": self.gens[a], "fingerprint": "SHA256:x"}}
        return {"accepted": True, "rc": 0, "result": {}}

    def act_(self, **o):
        return self.signed_call(self.dev, "/api/vault/oob-keys/act", "oob", extra={"oob": o})

    def test_off_by_default(self):
        os.environ.pop("NULLVAULT_OOB", None)
        self.assertEqual(self.req("/api/vault/oob-keys", headers=self.bearer(self.dev))[0], 404)

    def test_status_carries_host_pin(self):
        with mock.patch.object(oob, "bridge", self.fake_bridge):
            st, _, js, _ = self.req("/api/vault/oob-keys", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        self.assertEqual(js["host"], {"ip": "100.93.224.4", "port": 22, "user": "nvoob",
                                      "host_key": "SHA256:AidnqzUjcLmU714r+UOhGdcRbhGJXF5qBGmFUsa27MY"})
        self.assertEqual(js["generations"], self.gens)

    def test_stage_writes_pending_and_adds(self):
        pub = ed_pub()
        with mock.patch.object(oob, "bridge", self.fake_bridge):
            st, js, _, _ = self.act_(op="stage", action="medium", pubkey=pub)
        self.assertEqual(st, 200, js)
        self.assertEqual(js["result"]["gen"], 1)
        p = nullvault.nv_dir() / "oob" / "pending-medium.pub"
        self.assertEqual(p.read_text(), pub + "\n"); self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        self.assertIn("oob-key-add-medium", self.calls)
        rows = [json.loads(l) for l in (nullvault.nv_dir() / oob.LOG).read_text().splitlines()]
        self.assertEqual((rows[-1]["event"], rows[-1]["result"], rows[-1]["gen"]), ("stage", "ok", 1))
        self.assertTrue(ext.chain_verify(oob.LOG)[0])

    def test_bad_inputs(self):
        with mock.patch.object(oob, "bridge", side_effect=AssertionError("must not call")):
            for o in ({"op": "stage", "action": "low", "pubkey": "ssh-rsa AAAA"},
                      {"op": "stage", "action": "low", "pubkey": ed_pub() + ' x\ncommand="sh"'},
                      {"op": "stage", "action": "root", "pubkey": ed_pub()},
                      {"op": "exec", "action": "low"}, {"op": "revoke", "action": "low", "cmd": "x"}):
                st, js, _, _ = self.act_(**o)
                self.assertIn(st, (400,), (o, js))

    def test_confirm_must_match_server_generation(self):
        self.gens["low"] = 2
        with mock.patch.object(oob, "bridge", self.fake_bridge):
            st, js, _, _ = self.act_(op="confirm", action="low", gen=1)
            self.assertEqual((st, js["error"], js["current"]), (409, "not_current", 2))
            st, js, _, _ = self.act_(op="confirm", action="low", gen=2)
        self.assertEqual(st, 200, js); self.assertIn("oob-key-retire-low", self.calls)

    def test_rollback_and_revoke_route_to_fixed_ops(self):
        with mock.patch.object(oob, "bridge", self.fake_bridge):
            self.assertEqual(self.act_(op="rollback", action="hard")[0], 200)
            self.assertEqual(self.act_(op="revoke", action="hard")[0], 200)
        self.assertIn("oob-key-rollback-hard", self.calls); self.assertIn("oob-key-revoke-hard", self.calls)

    def test_bridge_missing_is_503(self):
        with mock.patch.object(oob, "bridge", side_effect=FileNotFoundError()):
            st, js, _, _ = self.act_(op="revoke", action="low")
        self.assertEqual((st, js["error"]), (503, "oob_unavailable"))

    def test_bearer_only_cannot_change_keys(self):
        with mock.patch.object(oob, "bridge", side_effect=AssertionError("must not call")):
            st = self.req("/api/vault/oob-keys/act", method="POST", headers=self.bearer(self.dev),
                          body={"oob": {"op": "revoke", "action": "low"}})[0]
        self.assertIn(st, (400, 401, 403))


def _root_without_cap_setuid():
    """True when root cannot change uid: systemd drops CAP_SETUID for User=root services that combine
    NoNewPrivileges= with MemoryDenyWriteExecute= (the Nullink deploy hook). A root sshd then cannot
    drop to its privsep user, so every login is reset before authentication."""
    if os.geteuid() != 0:
        return False
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                return not int(line.split()[1], 16) & (1 << 7)  # CAP_SETUID
    except (OSError, ValueError, IndexError):
        return False
    return False


@unittest.skipUnless(shutil.which("sshd") or os.path.exists("/usr/sbin/sshd"), "sshd not installed")
@unittest.skipIf(_root_without_cap_setuid(), "root without CAP_SETUID: a real sshd cannot drop to its privsep user here")
class RealSshdTests(TestCase):
    """The exact line nulldo builds, parsed and enforced by a real OpenSSH sshd (as this user, on 127.0.0.1)."""

    @classmethod
    def setUpClass(cls):
        cls.d = d = Path(tempfile.mkdtemp())
        n = load_script("deploy/nulldo/nulldo", "nulldo_sshd")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "host")], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "client")], check=True)
        key = (d / "client.pub").read_text().split()[1]
        (d / "state").mkdir(); (d / "gen.json").write_text('{"low": 1, "medium": 0, "hard": 0}'); (d / "rev.json").write_text("{}")
        (d / "ran").write_text("")
        wrapper = d / "nvoob-action"
        wrapper.write_text(textwrap.dedent(f"""\
            #!{sys.executable}
            import importlib.machinery, importlib.util, sys
            l = importlib.machinery.SourceFileLoader("m", {str(ROOT / DISPATCHER)!r})
            m = importlib.util.module_from_spec(importlib.util.spec_from_loader("m", l)); l.exec_module(m)
            m.STATE, m.GEN_FILE, m.REVOKED = {str(d / 'state')!r}, {str(d / 'gen.json')!r}, {str(d / 'rev.json')!r}
            def fake(v):
                open({str(d / 'ran')!r}, "a").write(v + "\\n"); return 0, "restarted; health 200"
            m.nulldo = fake
            m.main()
            """))
        wrapper.chmod(0o755)
        line = n.oob_line("low", 1, key).replace("/usr/local/sbin/nvoob-action", str(wrapper))
        cls.line_tailnet = line
        cls.line_local = line.replace('from="100.64.0.0/10"', 'from="127.0.0.1"')
        s = socket.socket(); s.bind(("127.0.0.1", 0)); cls.port = s.getsockname()[1]; s.close()
        (d / "ak").write_text(cls.line_local + "\n")
        (d / "sshd_config").write_text(textwrap.dedent(f"""\
            Port {cls.port}
            ListenAddress 127.0.0.1
            HostKey {d / 'host'}
            AuthorizedKeysFile {d / 'ak'}
            PidFile {d / 'sshd.pid'}
            StrictModes no
            UsePAM no
            PasswordAuthentication no
            KbdInteractiveAuthentication no
            PermitUserRC yes
            LogLevel ERROR
            """))
        cls.p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(d / "sshd_config")], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.p.terminate(); cls.p.wait(5)

    def ssh(self, cmd, *extra):
        import getpass
        return subprocess.run(["ssh", "-i", str(self.d / "client"), "-p", str(self.port), "-o", "IdentitiesOnly=yes",
                               "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={self.d / 'kh'}",
                               "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", *extra, f"{getpass.getuser()}@127.0.0.1", cmd],
                              capture_output=True, text=True, timeout=20)

    def test_probe_and_run_and_replay(self):
        r = self.ssh("probe")
        self.assertEqual(r.returncode, 10, r.stdout + r.stderr); self.assertIn("PROBE_OK action=low gen=1", r.stdout)
        now = int(time.time())
        r = self.ssh(f"run {now} abcdefghijklmnopqrstuv")
        self.assertEqual((r.returncode, r.stdout.split()[0]), (0, "OK"))
        self.assertEqual((self.d / "ran").read_text(), "reboot-low\n")
        self.assertEqual(self.ssh(f"run {now} abcdefghijklmnopqrstuv").returncode, 65)   # replay
        self.assertEqual(self.ssh(f"run {now - 500} zbcdefghijklmnopqrstuv").returncode, 65)
        self.assertEqual(self.ssh("reboot").returncode, 64)             # the client can never pick the command

    def test_no_pty_no_forwarding(self):
        r = self.ssh("probe", "-tt")
        self.assertEqual(r.returncode, 255); self.assertIn("PTY allocation request failed", r.stderr)   # no-pty enforced
        r = self.ssh("probe", "-o", "ExitOnForwardFailure=yes", "-L", "0:127.0.0.1:22")
        self.assertNotEqual(r.returncode, 0)                             # port forwarding refused

    def test_from_tailnet_refuses_loopback(self):
        (self.d / "ak").write_text(self.line_tailnet + "\n")
        try:
            r = self.ssh("probe")
            self.assertEqual(r.returncode, 255)                          # auth refused: not from 100.64.0.0/10
        finally:
            (self.d / "ak").write_text(self.line_local + "\n")
