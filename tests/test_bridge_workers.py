"""Web bridges: error text inside answers, rate-limit attempts, and the sign-in status file. No browser."""
from __future__ import annotations

import importlib.util
import os
import stat
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
URLS = {"deepseek": "https://chat.deepseek.com/a/chat/s/x", "chatgpt": "https://chatgpt.com/c/x"}


def load(name: str, root: Path):
    """Both bridges use the same module names, so import each in isolation."""
    folder = ROOT / "bridges" / name
    shared = ("page_js", "ds_selectors", "cg_selectors")
    saved = {key: sys.modules.pop(key) for key in shared if key in sys.modules}
    prefix = "DS" if name == "deepseek" else "CG"
    env = {f"{prefix}_HOME": str(root), "CG_JOBS_DIR": str(root / "jobs"), "NL_ROOT": str(root)}
    path = list(sys.path)
    try:
        with patch.dict(os.environ, env):
            spec = importlib.util.spec_from_file_location(f"bridge_{name}", folder / "worker.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
    finally:
        sys.path[:] = path
        for key in shared:
            sys.modules.pop(key, None)
        sys.modules.update(saved)
    return module


class BridgeCase(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def bridges(self):
        for name in URLS:
            with self.subTest(bridge=name):
                root = self.root / name
                (root / "login-req").mkdir(parents=True)
                worker = load(name, root)
                yield name, worker, worker.Bridge()

    def page(self, bridge, name, toasts=""):
        bridge.browser.detect = lambda: {
            "url": URLS[name], "hasInput": True, "signedIn": True, "iframes": [], "toasts": toasts,
        }

    def test_answers_about_errors_are_answers(self):
        for name, worker, bridge in self.bridges():
            self.page(bridge, name)
            for text in (
                "HTTP 429 means too many requests.", "Too many requests", "A rate limit caps calls per minute.",
                "The maximum length is 64. This conversation is too long to summarise.",
                "It means the server is busy. Try again later.", "A network error is a failed connection.",
            ):
                bridge.check_errors({"text": text})

    def test_site_notices_still_count(self):
        for name, worker, bridge in self.bridges():
            self.page(bridge, name, toasts="Too many requests")
            self.assertRaises(worker.RateLimited, bridge.check_errors, {"text": "fine"})
            self.page(bridge, name)
            banner = "The server is busy. Please try again later." if name == "deepseek" else "Something went wrong."
            self.assertRaises(worker.Busy, bridge.check_errors, {"text": banner})

    def test_rate_limited_message_is_given_up_after_max_attempts(self):
        for name, worker, bridge in self.bridges():
            said, done = [], []
            bridge.post = said.append
            bridge.write_result = lambda job, status, text: said.append(f"{status}: {text}")
            bridge.finish = lambda line, m, key: done.append(key)

            def limited(*_args):
                raise worker.RateLimited("too many requests")

            bridge.process = limited
            for attempt in range(worker.MAX_ATTEMPTS):
                self.assertEqual(done, [])
                bridge.handle_one(1, {"_file": "j.json"}, "k")
                self.assertEqual(bridge.state["blocked"]["kind"], "rate_limit")
            self.assertEqual(done, ["k"])
            self.assertTrue(any("after 3 tries" in text for text in said), said)

    def test_status_file_ignores_planted_symlinks(self):
        for name, worker, bridge in self.bridges():
            victim = self.root / name / "victim"
            victim.write_text("keep")
            victim.chmod(0o600)
            folder = worker.LOGIN_REQ_DIR
            (folder / ".status.tmp").symlink_to(victim)
            (folder / "status.json").symlink_to(victim)
            bridge.login_status("open", "hello")
            self.assertEqual(victim.read_text(), "keep")
            self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o600)
            status = folder / "status.json"
            self.assertFalse(status.is_symlink())
            self.assertIn("hello", status.read_text())
            self.assertEqual(stat.S_IMODE(status.stat().st_mode), 0o644)
            self.assertEqual(sorted(p.name for p in folder.iterdir()), [".status.tmp", "status.json"])


if __name__ == "__main__":
    unittest.main()
