"""Root launchers in deploy/nwis: startup order and symlink-safe work in the sandbox-writable scratch."""
import ast
import calendar
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import time
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "deploy" / "nwis"
LAUNCHERS = {"nwis-codex-job": ("codex",), "nwis-cursor-job": ("cursor", ".config", "cursor")}
HELPERS = ("open_scratch", "put_auth", "get_auth", "acct", "refresh_time", "merge_auth")
ME = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())


def helpers(name, scratch):
    """The launcher's scratch functions, without running the launcher."""
    tree = ast.parse((HERE / name).read_text())
    tree.body = [n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name in HELPERS]
    ns = {"os": os, "stat": stat, "uuid": uuid, "calendar": calendar, "json": json, "re": re, "time": time, "SCRATCH": str(scratch), "NBIS": ME}
    exec(compile(tree, name, "exec"), ns)
    return types.SimpleNamespace(**ns)


class ScratchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.scratch, self.host = Path(tmp.name, "scratch"), Path(tmp.name, "host")
        self.scratch.mkdir()
        self.host.mkdir(mode=0o755)

    def open(self, h, *parts):
        fd = h.open_scratch(*parts)
        self.addCleanup(os.close, fd)
        return fd

    def test_writes_private_auth_file_and_replaces_it(self):
        for name, parts in LAUNCHERS.items():
            with self.subTest(name):
                h = helpers(name, self.scratch)
                for data in (b"one", b"two"):
                    h.put_auth(self.open(h, *parts), data)
                target = self.scratch.joinpath(*parts)
                self.assertEqual(os.listdir(target), ["auth.json"])
                self.assertEqual((target / "auth.json").read_bytes(), b"two")
                self.assertEqual(stat.S_IMODE((target / "auth.json").stat().st_mode), 0o600)

    def test_symlink_at_any_component_is_refused(self):
        for name, parts in LAUNCHERS.items():
            for depth in range(len(parts)):
                with self.subTest(name, depth=depth), tempfile.TemporaryDirectory() as scratch:
                    parent = Path(scratch, *parts[:depth])
                    parent.mkdir(parents=True, exist_ok=True)
                    (parent / parts[depth]).symlink_to(self.host)
                    h = helpers(name, scratch)
                    with patch.object(os, "fchown", wraps=os.fchown) as fchown:
                        with self.assertRaises(OSError):
                            h.open_scratch(*parts)
                    self.assertEqual(fchown.call_count, depth)  # only the real parents
                    self.assertEqual(os.listdir(self.host), [])

    def test_symlinked_scratch_is_refused(self):
        self.scratch.rmdir()
        self.scratch.symlink_to(self.host)
        for name, parts in LAUNCHERS.items():
            with self.subTest(name), self.assertRaises(OSError):
                helpers(name, self.scratch).open_scratch(*parts)
        self.assertEqual(os.listdir(self.host), [])

    def test_directory_swapped_after_open_does_not_redirect_the_write(self):
        for name, parts in LAUNCHERS.items():
            with self.subTest(name):
                h = helpers(name, self.scratch)
                fd = self.open(h, *parts)
                target = self.scratch.joinpath(*parts)
                target.rename(target.with_name("moved"))
                target.symlink_to(self.host)
                h.put_auth(fd, b"x")
                self.assertEqual(os.listdir(self.host), [])

    def test_symlinked_auth_file_is_replaced_not_followed(self):
        victim = self.host / "victim"
        victim.write_bytes(b"keep")
        for name, parts in LAUNCHERS.items():
            with self.subTest(name):
                h = helpers(name, self.scratch)
                fd = self.open(h, *parts)
                auth = self.scratch.joinpath(*parts, "auth.json")
                auth.symlink_to(victim)
                h.put_auth(fd, b"new")
                self.assertEqual(victim.read_bytes(), b"keep")
                self.assertFalse(auth.is_symlink())

    def test_codex_sync_back_reads_only_plain_files_of_the_sandbox_user(self):
        h = helpers("nwis-codex-job", self.scratch)
        fd = self.open(h, "codex")
        auth = self.scratch / "codex" / "auth.json"
        self.assertIsNone(h.get_auth(fd))
        auth.write_bytes(b"{}")
        self.assertEqual(h.get_auth(fd), b"{}")
        with patch.object(ME, "pw_uid", ME.pw_uid + 1):
            self.assertIsNone(h.get_auth(fd))
        auth.unlink()
        (self.host / "secret").write_bytes(b"{}")
        auth.symlink_to(self.host / "secret")
        self.assertIsNone(h.get_auth(fd))
        auth.unlink()
        os.mkfifo(auth)  # must not block the launcher
        self.assertIsNone(h.get_auth(fd))

    def test_codex_sync_back_takes_only_plausible_token_strings(self):
        merge = helpers("nwis-codex-job", self.scratch).merge_auth

        def stamp(offset):
            return time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() + offset))

        def auth(when, tokens=(), **top):
            return {"auth_mode": "chatgpt", "last_refresh": when, **top, "tokens": {
                "id_token": "i", "access_token": "a", "refresh_token": "r", "account_id": "acct", **dict(tokens)}}
        cur = auth(stamp(-7200), OPENAI_API_KEY=None)
        new = {"id_token": "i2", "access_token": "a2", "refresh_token": "r2"}
        when = stamp(-5)
        good = auth(when, {**new, "extra": "x"}, OPENAI_API_KEY="planted", base_url="https://evil.example")
        self.assertEqual(json.loads(merge(cur, json.dumps(good))), {
            **cur, "last_refresh": when, "tokens": {**cur["tokens"], **new}})
        for label, bad in {
            "older": auth(stamp(-9000), new), "same": cur, "future": auth(stamp(86400), new),
            "not a date": auth("zzzz", new), "no date": auth(None, new),
            "other account": auth(when, {**new, "account_id": "other"}),
            "object token": auth(when, {**new, "access_token": {"a": 1}}),
            "newline in token": auth(when, {**new, "access_token": "a\n"}),
            "empty token": auth(when, {**new, "refresh_token": ""}), "not an object": [],
        }.items():
            with self.subTest(label):
                self.assertIsNone(merge(cur, json.dumps(bad)))
        for raw in (None, b"", b"{", b"\xff"):
            self.assertIsNone(merge(cur, raw))
        self.assertIsNone(merge(None, json.dumps(good)))

    def test_no_path_based_chown(self):
        for name in LAUNCHERS:
            self.assertNotIn("os.chown(", (HERE / name).read_text())


class CursorStartupTests(unittest.TestCase):
    def start(self, config):
        """Run the launcher from the top; fake root, and point its config and runtime into a temp dir."""
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp, "submit.json")
            if config is not None:
                cfg.write_text(config)
            src = (HERE / "nwis-cursor-job").read_text()
            for old, new in (("/etc/nullink-jobq/submit.json", cfg),
                             ("/opt/nwis-cursor/cursor-agent", Path(tmp, "missing"))):
                self.assertEqual(src.count(old), 1)
                src = src.replace(old, str(new))
            err = io.StringIO()
            with patch("os.geteuid", return_value=0), patch.dict(os.environ, SUDO_USER="nullink-codex"), \
                    patch("pwd.getpwnam", return_value=ME), patch("syslog.openlog"), \
                    patch.object(sys, "argv", ["nwis-cursor-job"]), contextlib.redirect_stderr(err), \
                    self.assertRaises(SystemExit) as caught:
                exec(compile(src, "nwis-cursor-job", "exec"), {"__name__": "__main__"})
        return caught.exception.code, err.getvalue()

    def test_disabled_worker_exits_78(self):
        for config in (None, "not json", "{}", '{"workers": {"cursor": false}}'):
            with self.subTest(config):
                code, err = self.start(config)
                self.assertEqual(code, 78)
                self.assertIn("cursor worker is wired but disabled", err)

    def test_enabled_worker_gets_past_the_check(self):
        code, err = self.start('{"workers": {"cursor": true}}')
        self.assertEqual(code, 97)
        self.assertIn("cursor runtime missing", err)

    def test_launchers_compile(self):
        for name in LAUNCHERS:
            compile((HERE / name).read_text(), name, "exec")


if __name__ == "__main__":
    unittest.main()
