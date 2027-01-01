import importlib.util, json, subprocess, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[1])); import ai_rooms as R
import server
from tests.test_auth import AuthBase

ROOT = Path(__file__).resolve().parents[1]
# Runs the real CLI in its own process, against the config directory in argv[1].
CLI = """
import runpy, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1]); import ai_rooms as R
R.BASE = Path(sys.argv[2]); R.CONFIG = R.BASE / "data/ai_rooms.json"; R.AUDIT = R.BASE / "data/audit.jsonl"
script = sys.argv[3]; sys.argv = [script, *sys.argv[4:]]
print("ready", flush=True)
runpy.run_path(script, run_name="__main__")
"""

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        R.CONFIG = Path(self.d.name) / "c.json"; R.AUDIT = Path(self.d.name) / "a.jsonl"
        self.auth = {"token_id": "t1", "name": "bot", "sessions": ["chatgpt", "deepseek", "replit"]}
    def tearDown(self): self.d.cleanup()
    def audit(self): return [json.loads(l) for l in R.AUDIT.read_text().splitlines()]

    def test_parse(self):
        self.assertEqual(R.parse("/room forge"), ("/room", "forge"))
        self.assertIsNone(R.parse("/roomy x")); self.assertIsNone(R.parse("hello"))
        self.assertIsNone(R.parse("/room a\nmore"))
    def test_default_rooms_exclude_deepseek_and_channels(self):
        c, r = R.handle("/rooms", "", self.auth)
        self.assertEqual([x["id"] for x in r["rooms"]], ["chatgpt"])
    def test_switch_and_where_audited(self):
        R.save({"channels": ["replit"], "connections": {"t1": {"allow_rooms": ["chatgpt", "forge"]}}})
        c, r = R.handle("/room", "Forge", self.auth, {"forge": "Forge (Bob)"})
        self.assertEqual((c, r["current"]), (200, "forge"))
        self.assertEqual(R.handle("/where", "", self.auth)[1]["current"], "forge")
        self.assertEqual(self.audit()[-1]["event"], "switch")
        self.assertTrue(R.allowed("t1", ["chatgpt"], "forge"))
    def test_room_refused_outside_allowlist(self):
        c, r = R.handle("/room", "deepseek", self.auth)
        self.assertEqual(c, 403); self.assertFalse(R.allowed("t1", ["deepseek"], "deepseek"))
    def test_channel_non_admin_refused_logged(self):
        c, r = R.handle("/channel", "replit", self.auth)
        self.assertEqual((c, r["error"]), (403, "not_admin"))
        self.assertEqual(self.audit()[-1]["reason"], "not_admin")
        self.assertEqual(R.handle("/channels", "", self.auth)[0], 403)
    def test_channel_admin(self):
        R.save({"channels": ["replit", "deepseek"], "connections": {"t1": {"admin": True}}})
        self.assertEqual([x["id"] for x in R.handle("/channels", "", self.auth)[1]["channels"]], ["replit"])
        c, r = R.handle("/channel", "replit", self.auth)
        self.assertEqual((c, r["kind"]), (200, "channel"))
        self.assertEqual(R.handle("/where", "", self.auth)[1]["kind"], "channel")
        self.assertEqual(R.handle("/room", "replit", self.auth)[0], 403)


class LockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name); (self.base / "data").mkdir()
        (self.base / "data/tokens.json").write_text(json.dumps({"tokens": [{"id": "t1", "sessions": ["chatgpt", "forge"]}]}))
        for name, val in (("CONFIG", self.base / "data/ai_rooms.json"), ("AUDIT", self.base / "data/audit.jsonl")):
            p = patch.object(R, name, val); p.start(); self.addCleanup(p.stop)
        R.save({"channels": ["replit"], "connections": {"t1": {"admin": True}}})

    def cli(self, *args):
        proc = subprocess.Popen([sys.executable, "-c", CLI, str(ROOT), str(self.base), str(ROOT / "scripts/ai-rooms.py"), *args],
                                stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close); self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline(), "ready\n")
        return proc

    def test_cli_waits_for_a_switch_in_progress_and_keeps_both_changes(self):
        with R.locked():
            d = R.load()
            proc = self.cli("admin", "t1", "off")
            with self.assertRaises(subprocess.TimeoutExpired):
                proc.wait(0.5)
            d["connections"]["t1"]["current"] = "forge"
            R.save(d)
        self.assertEqual(proc.wait(10), 0)
        self.assertEqual(R.load()["connections"]["t1"], {"admin": False, "current": "forge"})

    def test_server_switch_waits_for_the_cli_and_does_not_undo_it(self):
        switch = threading.Thread(target=R._set_current, args=("t1", "forge"))
        with R.locked():
            d = R.load()
            switch.start(); switch.join(0.3)
            self.assertTrue(switch.is_alive())
            d["connections"]["t1"]["admin"] = False
            R.save(d)
        switch.join(5)
        self.assertEqual(R.load()["connections"]["t1"], {"admin": False, "current": "forge"})
        self.assertEqual(list((self.base / "data").glob("*.tmp")), [])

    def test_cli_deny_of_admin_channel_is_refused_not_ok(self):
        proc = self.cli("deny", "t1", "replit")
        self.assertEqual(proc.wait(10), 2)
        self.assertIn("refused", proc.stdout.read())


class BearerAccessTests(AuthBase):
    """The rules apply to rooms the token was minted with, on every bearer route."""
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        for name in ("CONFIG", "AUDIT"):
            p = patch.object(R, name, Path(tmp.name) / name); p.start(); self.addCleanup(p.stop)
        rec, tok = server.create_api_token("bot", list(server.AGENT_SCOPES), ["chatgpt", "morc", "deepseek", "replit"])
        self.tid, self.h = rec["id"], {"Authorization": f"Bearer {tok}"}

    def codes(self, sid):
        return (self.req(f"/api/messages?session={sid}", headers=self.h)[0],
                self.req("/api/messages", "POST", {"text": "hi", "session_id": sid}, headers=self.h)[0])

    def rt_rooms(self):
        return self.req("/api/rt/whoami", headers=self.h)[2]["sessions"]

    def test_never_and_channel_rules_beat_token_sessions(self):
        self.assertEqual(self.codes("chatgpt"), (200, 200))
        for sid in ("deepseek", "replit"):
            self.assertEqual((sid, self.codes(sid)), (sid, (403, 403)))
        self.assertEqual(self.rt_rooms(), ["chatgpt", "morc"])
        R.save({"channels": ["replit"], "connections": {self.tid: {"admin": True}}})
        self.assertEqual(self.codes("replit"), (200, 200))
        self.assertEqual(self.codes("deepseek"), (403, 403))

    def test_deny_overrides_token_sessions_everywhere(self):
        self.assertEqual(self.req("/api/playground/chatgpt", headers=self.h)[0], 200)
        R.save({"channels": ["replit"], "connections": {self.tid: {"allow_rooms": ["morc"]}}})
        self.assertEqual(self.codes("chatgpt"), (403, 403))
        self.assertEqual(self.codes("morc"), (200, 200))
        self.assertEqual(self.rt_rooms(), ["morc"])
        self.assertEqual(self.req("/api/playground/chatgpt", headers=self.h)[0], 403)
        ids = {s["id"] for s in self.req("/api/sessions", headers=self.h)[2]["sessions"]}
        self.assertLessEqual(ids, {"morc"})

    def test_rule_lookup_failure_denies(self):
        with patch.object(R, "load", side_effect=RuntimeError("config")):
            self.assertEqual(self.req("/api/messages?session=chatgpt", headers=self.h)[0], 403)


if __name__ == "__main__": unittest.main()
