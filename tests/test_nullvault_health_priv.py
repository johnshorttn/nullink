"""Privileged server health (PROPOSAL 2026-11-30; John 1:48 PM ET "Add them"; docs/HEALTH-PRIVILEGED-INSTALL-PLAN.md).

nulldo health-journal|docker|smart|users|logins: argument-free, root/nullink callers only, sanitized JSON (no env,
labels, mounts, command lines, attempted usernames, tokens, emails), output cap, root-side cache. nulldo-bridge: five
fixed ops -> fixed argv, size check, the journal log never carries the data. Nullink: GET /api/vault/status/privileged
behind NULLVAULT_STATUS_PRIV (default off), full device token only, returns the scheduled snapshot immediately
(checked_at, age_s). POST /api/vault/status/refresh (device token, rate-limited) returns that snapshot first and
kicks a background refresh."""
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock, TestCase

import nullvault
import nullvault_status as st
import server
from tests.test_nullvault_power import load_script, Proc
from tests.test_nullvault_stage2 import S2Base

VERBS = ["health-journal", "health-docker", "health-smart", "health-users", "health-logins"]


class NulldoHealthTests(TestCase):
    def setUp(self):
        self.n = n = load_script("deploy/nulldo/nulldo", "nulldo_health")
        d = Path(tempfile.mkdtemp())
        n.LOG = str(d / "nulldo.log"); n.HEALTH_DIR = str(d / "health")
        self.ran = []
        self.journal = []
        n.run = self.fake_run

    def fake_run(self, argv, timeout=60):
        self.ran.append(argv)
        if argv[0] == self.n.JOURNALCTL:
            return 0, "\n".join(json.dumps(r) for r in self.journal) + "\nnot json\n", ""
        return 0, "", ""

    def call(self, who, *argv):
        import io, sys
        with mock.patch.object(self.n.os, "geteuid", return_value=0), mock.patch.object(self.n, "caller", return_value=who), \
                mock.patch.object(sys, "argv", ["nulldo", *argv]), mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                mock.patch("sys.stderr"):
            rc = self.n.main()
        return rc, out.getvalue()

    def test_callers_and_no_arguments(self):
        for v in VERBS:
            self.assertEqual(self.call("nvoob", v)[0], 126, v)
            self.assertEqual(self.call("morc", v)[0], 126, v)
            self.assertEqual(self.call("nullink", v, "x")[0], 2, v)
        self.assertEqual(self.ran, [])
        self.assertTrue(set(VERBS) <= set(self.n.ACTIONS) and set(VERBS) <= self.n.ROOT_OR_NULLINK)

    def test_scrub(self):
        s = self.n.scrub
        self.assertEqual(s("auth for john@example.com from 203.0.113.9 port 22"), "auth for [email] from [ip] port 22")
        for secret in ("token=abcd1234efgh", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.x.y", "password: hunter2xyz",
                       "ghp_0123456789abcdefABCDEF0123", "xoxb-123-456-abcdefghij", "nvd_abcdefghijklmnop",
                       "key AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                       "https://user:pw@host/x", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"):
            out = s("x " + secret)
            for frag in ("abcd1234efgh", "eyJhbG", "hunter2", "ghp_0", "xoxb-1", "nvd_abc", "BBBBBBBB", "user:pw", "OPENSSH"):
                self.assertNotIn(frag, out, (secret, out))
        self.assertLessEqual(len(s("a" * 500 + " b")), 160)
        self.assertEqual(s("line1\nline2\x00"), "line1 line2")

    def test_journal_counts_per_unit(self):
        self.journal = ([{"_SYSTEMD_UNIT": "cron.service", "MESSAGE": "fatal: token=SEKRET1234 for a@b.co",
                          "__REALTIME_TIMESTAMP": "1764528000000000"}] * 3 +
                        [{"SYSLOG_IDENTIFIER": "init", "MESSAGE": [1, 2]}, {"_SYSTEMD_UNIT": "bad unit;rm", "MESSAGE": "x"}])
        rc, out = self.call("nullink", "health-journal")
        js = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(self.ran[0][:6], [self.n.JOURNALCTL, "--no-pager", "-q", "-o", "json", "-p"])
        self.assertIn("--since", self.ran[0]); self.assertIn("-1h", self.ran[0])
        units = {u["unit"]: u for u in js["units"]}
        self.assertEqual(units["cron.service"]["count"], 3); self.assertEqual(units["init"]["last_message"], "")
        self.assertIn("other", units); self.assertNotIn("SEKRET", out); self.assertNotIn("a@b.co", out)
        self.assertEqual(js["total"], 5); self.assertFalse(js["cached"])

    def test_cache_ttl(self):
        self.call("root", "health-journal")
        rc, out = self.call("root", "health-journal")
        self.assertEqual(len(self.ran), 1); self.assertTrue(json.loads(out)["cached"])
        p = Path(self.n.HEALTH_DIR) / "health-journal.json"
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
        d = json.loads(p.read_text()); d["generated_at_epoch"] -= 61; p.write_text(json.dumps(d))
        self.call("root", "health-journal")
        self.assertEqual(len(self.ran), 2)

    def test_output_cap(self):
        data = {"units": [{"unit": f"u{i}", "last_message": "m" * 150} for i in range(400)]}
        text = self.n._fit(data, ["units"])
        self.assertLessEqual(len(text), self.n.HEALTH_MAX_BYTES); self.assertTrue(json.loads(text)["truncated"])

    def test_docker_drops_env_labels_mounts_cmd(self):
        cid = "a" * 64
        api = {"/containers/json?all=1": [{"Id": cid, "Names": ["/nullink-redroid"], "State": "running", "Status": "Up 2 weeks",
                                           "Command": "/init secret=CMDLEAK", "Labels": {"k": "LABELLEAK"}, "Mounts": [{"Source": "/MOUNTLEAK"}]}],
               f"/containers/{cid}/json": {"RestartCount": 2, "Config": {"Env": ["TOKEN=ENVLEAK"]},
                                           "State": {"Running": True, "StartedAt": "2026-11-30T00:00:00.1Z", "ExitCode": 0,
                                                     "OOMKilled": False, "Health": {"Status": "healthy", "Log": [{"Output": "LOGLEAK"}]}}}}
        with mock.patch.object(self.n, "_docker_get", side_effect=lambda p: api[p]), mock.patch.object(self.n.os.path, "exists", return_value=True):
            d = self.n.build_docker(now=time.mktime(time.strptime("2026-11-30 01:00:00", "%Y-%m-%d %H:%M:%S")) - time.timezone)
        text = json.dumps(d)
        for leak in ("CMDLEAK", "LABELLEAK", "MOUNTLEAK", "ENVLEAK", "LOGLEAK"):
            self.assertNotIn(leak, text)
        c = d["containers"][0]
        self.assertEqual((c["name"], c["state"], c["health"], c["restart_count"], c["uptime_s"]), ("nullink-redroid", "running", "healthy", 2, 3600))
        with mock.patch.object(self.n.os.path, "exists", return_value=False):
            self.assertEqual(self.n.build_docker()["reason"], "docker_not_running")

    def test_smart_parsing(self):
        with mock.patch.object(self.n.os.path, "exists", return_value=False):
            self.assertEqual(self.n._smart("sda")["status"], "not_installed")
        ok = {"smart_support": {"available": True, "enabled": True}, "smart_status": {"passed": True}, "temperature": {"current": 31},
              "ata_smart_attributes": {"table": [{"id": 5, "raw": {"value": 0}}, {"id": 197, "raw": {"value": 2}}, {"id": 1, "raw": {"value": 9}}]},
              "power_on_time": {"hours": 1000}, "serial_number": "SERIALLEAK"}
        unsup = {"smartctl": {"messages": [{"string": "/dev/sda: Device lacks SMART capability"}]}, "smart_support": {"available": False}}
        with mock.patch.object(self.n.os.path, "exists", return_value=True):
            self.n.run = lambda argv, timeout=60: (self.ran.append(argv), (0, json.dumps(ok), ""))[1]
            r = self.n._smart("sda")
            self.assertEqual(self.ran[-1], [self.n.SMARTCTL, "-H", "-A", "-j", "/dev/sda"])
            self.assertEqual(r["status"], "passed")
            self.assertEqual(r["attributes"], {"reallocated_sectors": 0, "pending_sectors": 2, "temperature_c": 31, "power_on_hours": 1000})
            self.assertNotIn("SERIALLEAK", json.dumps(r))
            self.n.run = lambda argv, timeout=60: (4, json.dumps(unsup), "")
            r = self.n._smart("sda")
            self.assertEqual(r["status"], "unsupported"); self.assertIn("lacks SMART", r["messages"][0])

    def test_smart_build_on_this_box(self):
        d = self.n.build_smart()
        self.assertIn("disks", d); self.assertIn("filesystems", d)
        for disk in d["disks"]:
            self.assertRegex(disk["device"], self.n.BLOCK_RE.pattern)

    def test_users_names_only(self):
        d = self.n.build_users(sample_s=0.05)
        self.assertTrue(d["users"]); self.assertGreater(d["processes"], 0)
        me = os.getpid()
        cmdline = Path(f"/proc/{me}/cmdline").read_bytes().split(b"\0")
        text = json.dumps(d)
        self.assertNotIn("cmdline", text)
        for arg in cmdline[1:]:
            if len(arg) > 20:
                self.assertNotIn(arg.decode(errors="ignore"), text)
        for u in d["users"]:
            self.assertLessEqual(len(u["top"]), 5); self.assertEqual(set(u), {"user", "uid", "procs", "cpu_pct", "rss_bytes", "top"})

    def test_logins_counts_no_usernames(self):
        sshd = lambda m: {"SYSLOG_IDENTIFIER": "sshd-session", "MESSAGE": m}
        self.journal = [sshd("Failed password for root from 203.0.113.5 port 4000 ssh2"),
                        sshd("Failed password for invalid user hunter2pass from 203.0.113.5 port 4001 ssh2"),
                        sshd("Invalid user ADMINTYPO from 198.51.100.7 port 22"),
                        sshd("Connection closed by authenticating user root 198.51.100.7 port 9 [preauth]"),
                        sshd("Accepted publickey for morc from 100.110.227.41 port 5 ssh2: ED25519 SHA256:abc"),
                        sshd("Failed password for root from not-an-ip port 1 ssh2"),
                        {"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "pam_unix(sudo:auth): authentication failure; user=x"}]
        d = self.n.build_logins()
        self.assertIn("SYSLOG_FACILITY=4", self.ran[0]); self.assertIn("-24h", self.ran[0])
        self.assertEqual(d["ssh"]["failed_password"], 2); self.assertEqual(d["ssh"]["invalid_user"], 1)
        self.assertEqual(d["ssh"]["preauth_closed"], 1)
        self.assertEqual(d["top_sources"], [{"ip": "203.0.113.5", "count": 2}, {"ip": "198.51.100.7", "count": 1}])
        self.assertEqual(d["accepted"], [{"who": "morc (publickey)", "count": 1}])
        self.assertEqual(d["other_auth_failures"], [{"service": "sudo", "count": 1}])
        text = json.dumps(d)
        for leak in ("hunter2pass", "ADMINTYPO", "100.110.227.41", "SHA256"):
            self.assertNotIn(leak, text)

    def test_deadline(self):
        self.n.HEALTH_DEADLINE_S = 1
        with mock.patch.object(self.n, "build_users", side_effect=lambda: time.sleep(3)):
            rc, out = self.call("root", "health-users")
        self.assertEqual(json.loads(out)["error"], "timeout")


class BridgeHealthTests(TestCase):
    def setUp(self):
        self.b = load_script("deploy/nulldo-bridge/nulldo-bridge", "nulldo_bridge_h")
        self.calls = []

    def runner(self, rc=0, out='{"ok": true, "units": []}'):
        def run(argv, **kw):
            self.calls.append((argv, kw["timeout"]))
            return Proc(rc, out)
        return run

    def test_fixed_ops(self):
        for v in VERBS:
            self.calls = []
            rep, follow = self.b.handle(json.dumps({"op": v}).encode(), "nullink", self.runner())
            self.assertEqual(self.calls, [(["/usr/local/sbin/nulldo", v], 45)])
            self.assertEqual((rep["accepted"], rep["result"]["ok"], follow), (True, True, None))
        for raw in (b'{"op":"health-journal --since -30d"}', b'{"op":"health"}', b'{"op":"health-journal","args":["x"]}'):
            self.assertFalse(self.b.handle(raw, "nullink", self.runner())[0]["accepted"])
        self.assertEqual(self.b.handle(b'{"op":"health-docker"}', "morc", self.runner())[0]["error"], "forbidden")

    def test_bad_or_large_output(self):
        self.assertEqual(self.b.handle(b'{"op":"health-users"}', "nullink", self.runner(0, "{" + "x" * 20000))[0]["error"], "bad_output")
        self.assertEqual(self.b.handle(b'{"op":"health-users"}', "nullink", self.runner(0, "oops"))[0]["error"], "bad_output")

    def test_log_has_no_data(self):
        import io
        sk = mock.MagicMock()
        sk.recv.return_value = b'{"op":"health-logins"}\n'
        err = io.StringIO()
        with mock.patch.object(self.b.socket, "socket", return_value=sk), mock.patch.object(self.b.os, "dup", return_value=0), \
                mock.patch.object(self.b, "peer_user", return_value="nullink"), \
                mock.patch.object(self.b, "nulldo", lambda *a, **k: (0, '{"ok": true, "top_sources": [{"ip": "203.0.113.5"}]}')), \
                mock.patch("sys.stderr", err):
            self.b.main()
        self.assertIn("health-logins", err.getvalue()); self.assertNotIn("203.0.113.5", err.getvalue())
        self.assertIn(b"203.0.113.5", sk.sendall.call_args[0][0])


class PrivilegedStatusTests(S2Base):
    def setUp(self):
        super().setUp()
        os.environ["NULLVAULT_STATUS_PRIV"] = "1"
        self.addCleanup(os.environ.pop, "NULLVAULT_STATUS_PRIV", None)
        st.reset_scheduler_state(); st._priv_limits = None
        self.ops = []

    def fake(self, reply):
        def f(op, device, timeout=None):
            self.ops.append(op)
            if isinstance(reply, Exception):
                raise reply
            return reply(op) if callable(reply) else reply
        return mock.patch.object(st, "priv_bridge", side_effect=f)

    def fill(self, now=None, force=True):
        st.scheduler_tick(now if now is not None else time.time(), force=force)

    def test_flag_off_and_auth(self):
        os.environ["NULLVAULT_STATUS_PRIV"] = "0"
        self.assertEqual(self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[0], 404)
        os.environ["NULLVAULT_STATUS_PRIV"] = "1"
        self.assertEqual(self.req("/api/vault/status/privileged")[0], 401)
        code, js, _, _ = self.signed_call(self.dev, "/api/vault/status/token", "status")
        self.assertEqual(self.req("/api/vault/status/privileged", headers={"Authorization": "Bearer " + js["status_token"]})[0], 401)

    def test_sections_cached_and_omitted_cleared(self):
        with self.fake(lambda op: {"accepted": True, "rc": 0, "result": {"ok": True, "verb": op}}):
            self.fill()
            ops = list(self.ops)
            code, _, js, _ = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))
            self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))
        self.assertEqual(code, 200, js)
        self.assertEqual({k: js[k]["verb"] for k in st.PRIV_SECTIONS}, st.PRIV_SECTIONS)
        self.assertTrue(all(js[k]["available"] for k in st.PRIV_SECTIONS))
        self.assertEqual(sorted(ops), sorted(st.PRIV_SECTIONS.values()))
        self.assertEqual(self.ops, ops)  # GET returns the snapshot and does not call the bridge
        self.assertIn("checked_at", js)
        self.assertIn("age_s", js)
        for k in st.PRIV_SECTIONS:
            self.assertIn("checked_at", js[k]); self.assertIn("age_s", js[k])
        code, _, card, _ = self.req("/api/vault/status", headers=self.bearer(self.dev))
        self.assertEqual((card["omitted"], card["privileged"]), ([], True))
        self.assertIn("checked_at", card)

    def test_bridge_missing_or_old(self):
        with self.fake(FileNotFoundError()):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual(js["docker"]["available"], False)
        self.assertEqual(js["docker"]["reason"], "bridge_not_installed")
        st.reset_scheduler_state()
        with self.fake({"accepted": False, "error": "unknown_op"}):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual(js["disks"]["reason"], "not_installed")
        st.reset_scheduler_state()
        with self.fake({"accepted": True, "result": {"ok": True, "available": False, "reason": "docker_not_running"}}):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertFalse(js["docker"]["available"]); self.assertEqual(js["docker"]["reason"], "docker_not_running")
        st.reset_scheduler_state()
        with self.fake({"accepted": True, "result": {"ok": False, "error": "journalctl_timeout", "units": []}}):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual((js["journal"]["available"], js["journal"]["reason"]), (False, "journalctl_timeout"))

    def test_sections_are_fetched_one_at_a_time(self):
        # vc23: five parallel connections vs MaxConnectionsPerSource=2 -> systemd dropped some -> ECONNRESET
        import threading
        live, peak = [0], [0]
        lk = threading.Lock()
        def slow(op):
            with lk:
                live[0] += 1; peak[0] = max(peak[0], live[0])
            time.sleep(0.02)
            with lk:
                live[0] -= 1
            return {"accepted": True, "result": {"ok": True, "verb": op}}
        with self.fake(slow):
            self.fill()
            js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual(peak[0], 1)
        self.assertTrue(all(js[k]["available"] for k in st.PRIV_SECTIONS))

    def test_dropped_connection_is_retried_once_then_clean_reason(self):
        calls = {"n": 0}
        def flaky(op):
            calls["n"] += 1
            if op == "health-docker" and calls.setdefault("docker", 0) < 1:
                calls["docker"] = 1
                raise ConnectionResetError(104, "Connection reset by peer")
            return {"accepted": True, "result": {"ok": True, "verb": op}}
        with mock.patch.object(st, "PRIV_RETRY_DELAY_S", 0), self.fake(flaky):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertTrue(js["docker"]["available"]); self.assertEqual(self.ops.count("health-docker"), 2)
        st.reset_scheduler_state(); self.ops.clear()
        with mock.patch.object(st, "PRIV_RETRY_DELAY_S", 0), self.fake(ConnectionResetError(104, "reset")):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual((js["docker"]["available"], js["docker"]["reason"]), (False, "bridge_busy"))
        self.assertEqual(self.ops.count("health-docker"), 2)          # one retry, no more

    def test_failure_shows_last_good_marked_stale_and_is_not_cached_long(self):
        with self.fake(lambda op: {"accepted": True, "result": {"ok": True, "verb": op, "count": 7}}):
            self.fill()
        st._priv_cache.clear()  # last-good and the snapshot stay
        with mock.patch.object(st, "PRIV_RETRY_DELAY_S", 0), self.fake(ConnectionResetError(104, "reset")):
            self.fill(); js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        d = js["docker"]
        self.assertTrue(d["available"]); self.assertTrue(d["stale"]); self.assertEqual(d["stale_reason"], "bridge_busy")
        self.assertEqual(d["count"], 7)

    def test_whole_fetch_is_bounded(self):
        with mock.patch.object(st, "PRIV_BUDGET_S", 0.5), self.fake(lambda op: (time.sleep(0.3), {"accepted": True, "result": {"ok": True}})[1]):
            t0 = time.monotonic()
            self.fill()
        self.assertLess(time.monotonic() - t0, 3)
        js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertIn("timeout", [js[k].get("reason") or js[k].get("stale_reason") for k in st.PRIV_SECTIONS])

    def test_rate_limit(self):
        # GET is a cheap snapshot read and is not rate-limited; refresh-now is.
        with self.fake({"accepted": True, "result": {"ok": True}}), mock.patch.object(st, "_kick_refresh"):
            self.fill()
            gets = [self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[0] for _ in range(st.PRIV_DEVICE_LIMIT[0] + 1)]
            self.assertEqual(set(gets), {200})
            codes = [self.req("/api/vault/status/refresh", "POST", {}, headers=self.bearer(self.dev))[0]
                     for _ in range(st.REFRESH_LIMIT[0] + 1)]
        self.assertEqual(codes[-1], 429); self.assertEqual(set(codes[:-1]), {200})

    def test_flag_off_keeps_omitted(self):
        os.environ["NULLVAULT_STATUS_PRIV"] = "0"
        card = self.req("/api/vault/status", headers=self.bearer(self.dev))[2]
        self.assertEqual((card["omitted"], card["privileged"]), (st.OMITTED, False))

    def test_get_privileged_is_pending_until_a_tick(self):
        js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
        self.assertEqual(js["docker"], {"available": False, "reason": "pending"})
        self.assertTrue(all(js[k]["reason"] == "pending" for k in st.PRIV_SECTIONS))

    def test_get_returns_snapshot_immediately_while_a_check_runs(self):
        with self.fake(lambda op: {"accepted": True, "result": {"ok": True, "verb": op, "n": 1}}):
            self.fill()
        go = threading.Event()
        def slow(op):
            go.wait(2)
            return {"accepted": True, "result": {"ok": True, "verb": op, "n": 2}}
        th = threading.Thread(target=lambda: st.scheduler_tick(1_700_000_600, force=True))
        with self.fake(slow):
            th.start()
            t0 = time.monotonic()
            js = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
            self.assertLess(time.monotonic() - t0, 0.8)
            self.assertEqual(js["docker"].get("n"), 1)  # last snapshot, not the in-flight check
            go.set(); th.join(3)
        self.assertFalse(th.is_alive())

    def test_refresh_returns_last_snapshot_first(self):
        with self.fake(lambda op: {"accepted": True, "result": {"ok": True, "verb": op}}):
            self.fill()
            before = self.req("/api/vault/status/privileged", headers=self.bearer(self.dev))[2]
            with mock.patch.object(st, "_kick_refresh") as kick:
                code, _, body, _ = self.req("/api/vault/status/refresh", "POST", {}, headers=self.bearer(self.dev))
            kick.assert_called_once()
        self.assertEqual(code, 200, body)
        self.assertTrue(body["ok"] and body["refreshing"])
        self.assertEqual(body["privileged"]["docker"]["checked_at"], before["docker"]["checked_at"])
        self.assertIn("status", body)
        self.assertIn("checked_at", body["status"])
        self.assertIn("device_status_refresh", server.VAULT_AUDIT_FILE.read_text())

    def test_status_token_cannot_refresh(self):
        code, js, _, _ = self.signed_call(self.dev, "/api/vault/status/token", "status")
        self.assertEqual(code, 200, js)
        self.assertEqual(self.req("/api/vault/status/refresh", "POST", {},
                                  headers={"Authorization": "Bearer " + js["status_token"]})[0], 401)

    def test_intervals_and_failed_checks_retry_in_30s(self):
        t0 = 1_700_000_000
        with self.fake(lambda op: {"accepted": True, "result": {"ok": True, "verb": op}}):
            self.fill(now=t0, force=True)
            self.assertEqual(sorted(self.ops), sorted(st.PRIV_SECTIONS.values()))
            self.ops.clear()
            self.fill(now=t0 + 15, force=False)
            self.assertEqual(self.ops, [])
            self.fill(now=t0 + 30, force=False)
            self.assertEqual(self.ops, ["health-docker"])
            self.ops.clear()
            self.fill(now=t0 + 60, force=False)
            self.assertEqual(sorted(self.ops), ["health-docker", "health-journal", "health-users"])
            self.ops.clear()
            self.fill(now=t0 + 300, force=False)
            self.assertIn("health-logins", self.ops)
            self.assertNotIn("health-smart", self.ops)
            self.ops.clear()
            self.fill(now=t0 + 600, force=False)
            self.assertIn("health-smart", self.ops)
        st.reset_scheduler_state(); self.ops.clear()
        with self.fake(TimeoutError("budget")):
            self.fill(now=t0, force=True)
            self.assertIn("health-smart", self.ops)
            self.ops.clear()
            self.fill(now=t0 + 29, force=False)
            self.assertNotIn("health-smart", self.ops)
            self.fill(now=t0 + 30, force=False)
            self.assertIn("health-smart", self.ops)

    def test_snapshot_and_history_written(self):
        with self.fake(lambda op: {"accepted": True, "result": {"ok": True, "verb": op}}):
            self.fill()
        snap = json.loads((nullvault.nv_dir() / "status_snapshot.json").read_text())
        self.assertIn("basic", snap)
        self.assertTrue(all(k in snap["privileged"] for k in st.PRIV_SECTIONS))
        hist = (nullvault.nv_dir() / "status_history.jsonl").read_text()
        self.assertIn('"section":"docker"', hist)
        self.assertIn('"section":"basic"', hist)
        # compact metadata only: no section payloads
        self.assertNotIn("health-docker", hist)
