"""deploy_worker safe update (2026-10-21): ff-only, refusals + alert, backup, --keep rollback."""
import os
import re
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy import deploy_worker as dw


def sh(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.origin, self.prod, self.dev = t / "origin.git", t / "prod", t / "dev"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], check=True)
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.dev)], check=True)
        for d in (self.dev,):
            sh(d, "config", "user.email", "t@t"); sh(d, "config", "user.name", "t")
        (self.dev / "a.txt").write_text("v1\n")
        sh(self.dev, "add", "."); sh(self.dev, "commit", "-qm", "v1"); sh(self.dev, "push", "-q", "origin", "HEAD:main")
        subprocess.run(["git", "clone", "-q", "-b", "main", str(self.origin), str(self.prod)], check=True)
        sh(self.prod, "config", "user.email", "t@t"); sh(self.prod, "config", "user.name", "t")
        self.state = t / "state"
        self.alerts = []
        cfg = {"path": str(self.prod), "branch": "main", "services": ["x.service"],
               "health_checks": [{"url": "http://127.0.0.1:1/health"}], "test_commands": [],
               "resolved_path": self.prod}
        self.cfg = cfg
        self.health = [True]
        self.patches = [
            patch.object(dw, "STATE", self.state),
            patch.object(dw, "load_config", lambda repo: dict(cfg)),
            patch.object(dw, "restart", lambda services: None),
            patch.object(dw, "health_ok", lambda check: self.health.pop(0) if len(self.health) > 1 else self.health[0]),
            patch.object(dw, "alert", lambda repo, msg: self.alerts.append(msg)),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def push(self, content):
        (self.dev / "a.txt").write_text(content)
        sh(self.dev, "commit", "-qam", content.strip()); sh(self.dev, "push", "-q", "origin", "HEAD:main")
        return sh(self.dev, "rev-parse", "HEAD")

    def test_fast_forward_with_backup(self):
        c = self.push("v2\n")
        dw.deploy("o/r", c)
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), c)
        self.assertEqual((self.prod / "a.txt").read_text(), "v2\n")
        self.assertEqual(sh(self.prod, "rev-parse", "--abbrev-ref", "HEAD"), "main")
        self.assertEqual(len(list((self.state / "backups").glob("*.tgz"))), 1)
        self.assertEqual(self.alerts, [])

    def test_untracked_files_survive(self):
        (self.prod / "runtime.env").write_text("keep")
        c = self.push("v2\n")
        dw.deploy("o/r", c)
        self.assertEqual((self.prod / "runtime.env").read_text(), "keep")

    def test_refuses_tracked_changes(self):
        (self.prod / "a.txt").write_text("local edit\n")
        c = self.push("v2\n")
        with self.assertRaises(dw.Refused):
            dw.deploy("o/r", c)
        self.assertEqual((self.prod / "a.txt").read_text(), "local edit\n")
        self.assertIn("tracked production changes", self.alerts[0])

    def test_refuses_non_fast_forward(self):
        (self.prod / "b.txt").write_text("local commit\n")
        sh(self.prod, "add", "."); sh(self.prod, "commit", "-qm", "local")
        c = self.push("v2\n")
        before = sh(self.prod, "rev-parse", "HEAD")
        with self.assertRaises(dw.Refused):
            dw.deploy("o/r", c)
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), before)
        self.assertIn("not a fast-forward", self.alerts[0])

    def test_health_failure_rolls_back_without_hard_reset(self):
        prev = sh(self.prod, "rev-parse", "HEAD")
        c = self.push("v2\n")
        self.health = [False, True]
        calls = []
        real = dw.git
        with patch.object(dw, "git", lambda repo, *a, **k: (calls.append(a), real(repo, *a, **k))[1]):
            with self.assertRaises(RuntimeError):
                dw.deploy("o/r", c)
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), prev)
        self.assertEqual((self.prod / "a.txt").read_text(), "v1\n")
        self.assertFalse(any("--hard" in a for a in calls))
        self.assertIn(("reset", "--keep", prev), calls)
        self.assertIn("rolled back", self.alerts[0])

    def test_no_hard_reset_in_source(self):
        src = Path(dw.__file__).read_text()
        self.assertNotIn('"--hard"', src)

    def test_malicious_hooks_and_fsmonitor_do_not_run(self):
        marker = Path(self.tmp.name) / "pwned"
        script = Path(self.tmp.name) / "evil.sh"
        script.write_text(f"#!/bin/sh\ntouch {marker}\n")
        script.chmod(0o755)
        for hook in ("post-merge", "post-checkout", "reference-transaction"):
            (self.prod / ".git" / "hooks" / hook).symlink_to(script)
        sh(self.prod, "config", "core.fsmonitor", str(script))
        marker.unlink(missing_ok=True)
        dw.deploy("o/r", self.push("v2\n"))
        self.assertFalse(marker.exists())

    def test_as_root_only_git_and_tests_run_and_both_drop_privileges(self):
        """Fake root: record what each child would be started with, then run it as ourselves."""
        self.cfg["test_commands"] = [["/bin/sh", "-c", "test -f a.txt"]]
        seen, chowned = [], []
        real = subprocess.run

        def fake_run(args, **kw):
            seen.append((args[0], {k: kw.pop(k, None) for k in ("user", "group", "extra_groups", "env")}))
            return real(args, **kw)

        commit = self.push("v2\n")
        account = dw.pwd.struct_passwd(("deployer", "x", os.getuid(), 4242, "", "/", "/bin/sh"))
        with patch.object(dw.os, "geteuid", return_value=0), patch.object(dw.pwd, "getpwuid", return_value=account), \
                patch.object(dw.os, "chown", lambda p, u, g: chowned.append((u, g))), \
                patch.dict(os.environ, ROOT_SECRET="x"), patch.object(dw.subprocess, "run", fake_run):
            dw.deploy("o/r", commit)
        uid = (self.prod / ".git").stat().st_uid
        self.assertEqual({program for program, _ in seen}, {"/usr/bin/git", "/bin/sh"})
        for program, kw in seen:
            self.assertEqual((kw["user"], kw["group"], kw["extra_groups"]), (uid, 4242, []), program)
            self.assertNotIn("ROOT_SECRET", kw["env"])
        self.assertEqual(chowned, [(uid, 4242)])

    def test_root_owned_git_dir_is_refused(self):
        with patch.object(dw.os, "geteuid", return_value=0), \
                patch.object(dw.os, "lstat", return_value=types.SimpleNamespace(st_uid=0)), \
                patch.object(dw.subprocess, "run") as started:
            with self.assertRaisesRegex(RuntimeError, "owned by root"):
                dw.git(self.prod, "status")
        started.assert_not_called()

    def test_refuses_paths_the_deploy_user_does_not_own(self):
        before = sh(self.prod, "rev-parse", "HEAD")
        commit = self.push("v2\n")
        real = os.lstat
        for foreign in (self.prod / ".git" / "HEAD", self.prod):
            def lstat(path, **kw):
                st = real(path, **kw)
                return types.SimpleNamespace(st_uid=st.st_uid + 1) if str(path) == str(foreign) else st
            with self.subTest(foreign), patch.object(dw.os, "lstat", lstat):
                with self.assertRaises(dw.Refused):
                    dw.deploy("o/r", commit)
                self.assertIn(str(foreign), self.alerts[-1])
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), before)

    @unittest.skipUnless(os.geteuid() == 0, "needs root to really drop privileges")
    def test_real_privilege_drop(self):
        os.chmod(self.tmp.name, 0o755)
        account = dw.pwd.getpwnam("nobody")
        self.cfg["test_commands"] = [["/bin/sh", "-c", f'test "$(id -u)" = {account.pw_uid} && touch written']]
        commit = self.push("v2\n")
        for root in (self.prod, self.origin):  # origin is a local path, so git checks its owner too
            for path in (root, *root.rglob("*")):
                os.chown(path, account.pw_uid, account.pw_gid, follow_symlinks=False)
        dw.deploy("o/r", commit)
        self.assertEqual((self.prod / "a.txt").stat().st_uid, account.pw_uid)

    def test_root_service_does_not_run_code_from_the_checkout(self):
        deploy = Path(dw.__file__).parent
        for line in (deploy / "nullink-deploy-hook.service").read_text().splitlines():
            if line.startswith(("ExecStart=", "Environment=NULLINK_DEPLOY_WORKER=")):
                self.assertIn("/usr/local/lib/nullink-deploy/", line)
                self.assertNotIn("/opt/nullink", line)

    def test_push_during_a_deploy_waits_and_is_deployed(self):
        commit = self.push("v2\n")
        self.state.mkdir()
        with (self.state / "deploy__o__r.lock").open("w") as held:
            dw.fcntl.flock(held, dw.fcntl.LOCK_EX)
            with patch.object(dw.time, "sleep", side_effect=lambda s: dw.fcntl.flock(held, dw.fcntl.LOCK_UN)) as slept:
                dw.deploy("o/r", commit)
        slept.assert_called_once()
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), commit)

    def test_abandoned_wait_alerts_and_fails(self):
        commit = self.push("v2\n")
        self.state.mkdir()
        with (self.state / "deploy__o__r.lock").open("w") as held, patch.object(dw, "LOCK_TIMEOUT", 0):
            dw.fcntl.flock(held, dw.fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                dw.deploy("o/r", commit)
        self.assertIn("abandoned", self.alerts[0])

    def test_other_repositories_do_not_block(self):
        commit = self.push("v2\n")
        self.state.mkdir()
        with (self.state / "deploy__o__other.lock").open("w") as held, patch.object(dw, "LOCK_TIMEOUT", 0):
            dw.fcntl.flock(held, dw.fcntl.LOCK_EX)
            dw.deploy("o/r", commit)
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), commit)

    def test_older_push_running_after_a_newer_one_is_a_quiet_no_op(self):
        older, newer = self.push("v2\n"), self.push("v3\n")
        dw.deploy("o/r", newer)
        dw.deploy("o/r", older)
        self.assertEqual(sh(self.prod, "rev-parse", "HEAD"), newer)
        self.assertEqual(self.alerts, [])

    def test_branch_forced_back_is_still_refused(self):
        older, newer = self.push("v2\n"), self.push("v3\n")
        dw.deploy("o/r", newer)
        sh(self.dev, "push", "-qf", "origin", f"{older}:main")
        with self.assertRaises(dw.Refused):
            dw.deploy("o/r", older)
        self.assertIn("not a fast-forward", self.alerts[0])

    def test_hook_and_master_gateway_use_different_ports(self):
        deploy = Path(dw.__file__).parent

        def port(name, pattern):
            return re.search(pattern + r"(\d+)", (deploy / name).read_text()).group(1)
        hook = port("nullink-deploy-hook.service", "NULLINK_DEPLOY_PORT=")
        master = port("nullink-master-gateway.service", "MASTER_PORT=")
        self.assertNotEqual(hook, master)
        self.assertEqual(hook, port("Caddyfile.deploy.example", r"127\.0\.0\.1:"))
        self.assertEqual(hook, port("install-deploy-hook.sh", r"127\.0\.0\.1:"))
        self.assertEqual(master, port("Caddyfile.master.example", r"127\.0\.0\.1:"))


if __name__ == "__main__":
    unittest.main()
