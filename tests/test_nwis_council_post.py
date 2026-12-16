"""Tests for the dispatcher-side Council relay (deploy/nwis). Standard library only."""
import importlib.util
import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "deploy" / "nwis"
spec = importlib.util.spec_from_file_location("nwis_council_post", HERE / "nwis_council_post.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

FAKE_TOKEN = "a2a_" + "T" * 40  # test-only value, not a real token


def ev(kind, **item):
    return json.dumps({"type": kind, "item": item})


STREAM = "\n".join([
    "NWIS-LOCK: ACQUIRED NBiS workspace lock: job abc unit x token 1 head y",
    json.dumps({"type": "thread.started", "thread_id": "t"}),
    ev("item.completed", type="command_execution", command="env", aggregated_output="SECRET_CMD_OUTPUT=1"),
    ev("item.completed", type="agent_message", text="Working on it."),
    ev("item.completed", type="reasoning", text="private reasoning"),
    ev("item.completed", type="agent_message", text="Done. All checks passed."),
    json.dumps({"type": "turn.completed", "usage": {}}),
]).encode()


class Extract(unittest.TestCase):
    def test_last_agent_message_only(self):
        final, failure = cp.extract_final_message(STREAM)
        self.assertEqual(final, "Done. All checks passed.")
        self.assertIsNone(failure)
        post = cp.build_post("abcdef0123", 0, False, 65, STREAM, 1800)
        self.assertIn("NBiS job abcdef01 succeeded (exit 0, 1m05s).", post)
        self.assertIn("Done. All checks passed.", post)
        self.assertNotIn("SECRET_CMD_OUTPUT", post)
        self.assertNotIn("private reasoning", post)
        self.assertNotIn("NWIS-LOCK", post)
        self.assertNotIn("Working on it.", post)

    def test_failure_event_used_when_no_message(self):
        raw = json.dumps({"type": "turn.failed", "error": {"message": "usage limit reached"}}).encode()
        post = cp.build_post("abcdef0123", 1, False, 3, raw, 1800)
        self.assertIn("failed (exit 1, 3s)", post)
        self.assertIn("usage limit reached", post)

    def test_no_message(self):
        post = cp.build_post("abcdef0123", 137, True, 3, b"", 1800)
        self.assertIn("stopped (cancelled", post)
        self.assertIn("No final runner message", post)


class Sanitize(unittest.TestCase):
    def test_secrets_redacted(self):
        text = "\n".join([
            "token: " + FAKE_TOKEN,
            "Authorization: Bearer abcdef123456789",
            "password=hunter2",
            "OPENAI_API_KEY = 'xyz'",
            "ghp_" + "a" * 36,
            "sk-" + "b" * 30,
            "clone https://user:pw@example.com/repo",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
            "literal " + FAKE_TOKEN,
        ])
        out = cp.sanitize(text, (FAKE_TOKEN,))
        for bad in (FAKE_TOKEN, "abcdef123456789", "hunter2", "xyz", "a" * 36, "b" * 30, "user:pw", "\nabc\n"):
            self.assertNotIn(bad, out, bad)
        self.assertIn("[redacted", out)

    def test_mentions_and_controls_neutralized(self):
        out = cp.sanitize("@Jinx please look\x1b[31m\x00 at @Codex and email a@b")
        self.assertNotIn("@Jinx", out)
        self.assertNotIn("@Codex", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x00", out)
        self.assertIn("a@b", out)

    def test_cap(self):
        raw = ev("item.completed", type="agent_message", text="x" * 10000).encode()
        post = cp.build_post("abcdef0123", 0, False, 1, raw, 1800)
        self.assertLessEqual(len(post), 1800)
        self.assertIn("truncated by the Council dispatcher", post)


class _Fake(BaseHTTPRequestHandler):
    calls = []
    status = 200

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n))
        _Fake.calls.append({"auth": self.headers.get("Authorization"), "body": body, "path": self.path})
        if _Fake.status != 200:
            self.send_response(_Fake.status); self.end_headers(); self.wfile.write(b'{"error":"unauthorized"}'); return
        resp = {"jsonrpc": "2.0", "id": body["id"], "result": {"task": {"artifacts": [
            {"name": "receipt", "parts": [{"kind": "text", "text": "Posted to Nullink room 'council' as message 1234. No agent auto-replies; read later with /read 1234."}]}]}}}
        data = json.dumps(resp).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(data)

    def log_message(self, *a):
        pass


class Relay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.tok = d / "codex-runner.token"
        self.tok.write_text(FAKE_TOKEN + "\n"); os.chmod(self.tok, 0o600)
        self.cap = d / "cap.out"; self.cap.write_bytes(STREAM)
        _Fake.calls = []; _Fake.status = 200
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fake)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.cfg = d / "cfg.json"
        self.write_cfg({})

    def write_cfg(self, extra):
        base = {"enabled": True, "url": "http://127.0.0.1:%d/a2a" % self.srv.server_address[1],
                "token_file": str(self.tok), "projects": ["nbis"], "max_chars": 1800}
        base.update(extra)
        self.cfg.write_text(json.dumps(base)); os.chmod(self.cfg, 0o644)

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); self.tmp.cleanup()

    def test_posts_as_codex_runner_and_reports_id(self):
        res = cp.relay("abcdef0123", "nbis", 0, False, 12, str(self.cap), str(self.cfg))
        self.assertEqual(res, "posted Council message 1234 (%d chars)" % len(_Fake.calls[0]["body"]["params"]["message"]["parts"][0]["text"]))
        self.assertEqual(len(_Fake.calls), 1)
        self.assertEqual(_Fake.calls[0]["auth"], "Bearer " + FAKE_TOKEN)
        msg = _Fake.calls[0]["body"]["params"]["message"]
        self.assertEqual(_Fake.calls[0]["body"]["method"], "message/send")
        self.assertIn("Done. All checks passed.", msg["parts"][0]["text"])
        self.assertNotIn(FAKE_TOKEN, res)

    def test_disabled_or_missing_config_skips(self):
        self.write_cfg({"enabled": False})
        self.assertTrue(cp.relay("abcdef0123", "nbis", 0, False, 1, str(self.cap), str(self.cfg)).startswith("skipped"))
        self.assertTrue(cp.relay("abcdef0123", "nbis", 0, False, 1, str(self.cap), str(self.cfg) + ".missing").startswith("skipped"))
        self.assertEqual(_Fake.calls, [])

    def test_other_project_skips(self):
        self.assertTrue(cp.relay("abcdef0123", "nullink", 0, False, 1, str(self.cap), str(self.cfg)).startswith("skipped"))
        self.assertEqual(_Fake.calls, [])

    def test_world_readable_token_refused(self):
        os.chmod(self.tok, 0o644)
        res = cp.relay("abcdef0123", "nbis", 0, False, 1, str(self.cap), str(self.cfg))
        self.assertTrue(res.startswith("failed"), res)
        self.assertEqual(_Fake.calls, [])

    def test_http_error_does_not_raise_or_leak(self):
        _Fake.status = 401
        res = cp.relay("abcdef0123", "nbis", 0, False, 1, str(self.cap), str(self.cfg))
        self.assertEqual(res, "failed: A2A HTTP 401")

    def test_unreachable_gateway(self):
        self.write_cfg({"url": "http://127.0.0.1:9/a2a", "timeout_s": 2})
        res = cp.relay("abcdef0123", "nbis", 0, False, 1, str(self.cap), str(self.cfg))
        self.assertTrue(res.startswith("failed"), res)
        self.assertNotIn(FAKE_TOKEN, res)


class LauncherWiring(unittest.TestCase):
    def test_launcher_tees_and_relays_after_job(self):
        src = (HERE / "nwis-codex-job").read_text()
        self.assertIn("nwis-council-post", src)
        self.assertIn("stdout=subprocess.PIPE, stderr=subprocess.STDOUT", src)
        self.assertIn("council_report(rc if rc >= 0 else 128 - rc)", src)
        # the sandbox wrapper and manifest are untouched by this change: no token bind, no egress change
        self.assertNotIn("a2a", (HERE / "nwis-wrap.sh").read_text())


if __name__ == "__main__":
    unittest.main()
