"""Job switcher, pause and auto-switch on the job progress board (static/job-switch.js + job-progress.js).
Viewer controls only: nothing here can pause, cancel or change a job, and the helper stays read-only."""
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import server
from tests.test_job_progress import GateTests as _ProgressGate
from tests.test_auth import totp_code

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")


def run_node(node, *args, **kw):
    """Run Node with --jitless. The deploy hook's service sets MemoryDenyWriteExecute=true, which stops
    Node's JIT from mapping executable memory (V8 fatal error, exit -5). --jitless avoids that.
    If a Node build rejects the flag, fall back to running without it."""
    r = subprocess.run([node, "--jitless", *args], **kw)
    if r.returncode != 0 and "bad option" in (r.stderr or "") and "--jitless" in (r.stderr or ""):
        r = subprocess.run([node, *args], **kw)
    return r
STATIC = ROOT / "static"


@unittest.skipUnless(NODE, "node not installed")
class JobSwitchJsTests(unittest.TestCase):
    def test_switch_logic(self):
        r = run_node(NODE, str(ROOT / "tests" / "js" / "job_switch_test.js"), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK 10", r.stdout)

    def test_board_in_dom_harness(self):
        r = run_node(NODE, str(ROOT / "tests" / "js" / "job_progress_ui_test.js"), cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK board", r.stdout)


class SwitcherWiringTests(unittest.TestCase):
    html = (STATIC / "job-progress.html").read_text()
    js = (STATIC / "job-progress.js").read_text()
    sw = (STATIC / "job-switch.js").read_text()
    css = (STATIC / "job-progress.css").read_text()

    def test_controls_present_and_switch_loaded_first(self):
        for i in ('id="job-prev"', 'id="job-next"', 'id="job-pick"', 'id="job-count"', 'id="job-list"',
                  'id="pause-toggle"', 'id="auto-switch"', 'id="paused-badge"', 'id="switch-note"'):
            self.assertIn(i, self.html)
        self.assertLess(self.html.index("/job-switch.js"), self.html.index("/job-progress.js"))

    def test_big_tap_targets_and_no_swipe(self):
        self.assertIn("min-height:52px", self.css)
        self.assertIn("min-height:56px", self.css)
        for s in (self.js, self.sw):
            for ev in ("touchstart", "touchmove", "touchend", "swipe", "pointermove"):
                self.assertNotIn(ev, s)
        self.assertIn('"ArrowLeft"', self.js)
        self.assertIn('"ArrowRight"', self.js)

    def test_selection_in_url_and_refresh_keeps_it(self):
        self.assertIn("history.replaceState", self.js)
        self.assertIn("JS.fromUrl(location.search)", self.js)
        self.assertIn("REFRESH_MS = 30000", self.js)

    def test_pause_is_viewer_only_and_persists(self):
        self.assertIn('"nl.progress.paused"', self.js)
        self.assertIn('"nl.progress.autoswitch"', self.js)
        self.assertIn("Switched to new job", self.js)
        self.assertIn("if (paused && data) return;", self.js)
        # the page only ever GETs the read-only progress API: no POST, no cancel/pause endpoints
        self.assertEqual(re.findall(r"fetch\(([^,]+)", self.js), ['"/api/progress/" + project'])
        for bad in ("method:", "POST", "agent_cancel", "/cancel", "queue/pause", "pause_queue"):
            self.assertNotIn(bad, self.js)
            self.assertNotIn(bad, self.sw)

    def test_text_only_rendering(self):
        for s in (self.js, self.sw):
            self.assertNotIn("innerHTML", s)
            self.assertNotIn("insertAdjacentHTML", s)
        # picker shows only id, state and time
        picker = self.js[self.js.index("function openPicker"):self.js.index("function renderSwitcher")]
        self.assertIn("j.short_id", picker)
        for field in ("prompt", "title", "session", "output", "command", "path"):
            self.assertNotIn("j." + field, picker)


class SwitcherGateTests(_ProgressGate):
    """Same owner-only access as the board; the new script is served by the same gate."""

    def test_script_and_linkable_url(self):
        st, _, cookie = self.login(totp_code())
        self.assertEqual(self.req("/job-switch.js", cookie=cookie)[0], 200)
        st, _, _, data = self.req("/progress/nbis?job=" + "a" * 32, cookie=cookie)
        self.assertEqual(st, 200)
        self.assertIn(b"/job-switch.js", data)

    def test_anonymous_and_guest_still_refused(self):
        self.assertIn(self.req("/api/progress/nbis")[0], (401, 403))
        st, _, cookie = self.login(totp_code())
        with patch.object(server, "get_session", lambda tok, touch=False: {"id": "g", "method": "guest", "scope": "read"} if tok else None):
            self.assertEqual(self.req("/api/progress/nbis?job=x", cookie=cookie)[0], 403)


if __name__ == "__main__":
    unittest.main()
