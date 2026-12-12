"""Files sort + "Latest of similar names" (static/fm-sort.js) — runs the node test harness."""
import shutil
import subprocess
import unittest
from pathlib import Path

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


@unittest.skipUnless(NODE, "node not installed")
class FmSortJsTests(unittest.TestCase):
    def test_js_sort_and_grouping(self):
        r = run_node(NODE, str(ROOT / "tests" / "js" / "fm_sort_test.js"), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK 9", r.stdout)


class FmSortWiringTests(unittest.TestCase):
    def test_index_loads_sort_before_manager_and_has_control(self):
        html = (ROOT / "static" / "index.html").read_text()
        self.assertIn('id="fm-sort"', html)
        self.assertLess(html.index("/fm-sort.js"), html.index("/files-manager.js"))

    def test_manager_uses_sort_storage_and_upload_last_modified(self):
        js = (ROOT / "static" / "files-manager.js").read_text()
        self.assertIn('"nl.fm.sort"', js)
        self.assertIn("last_modified: f.lastModified", js)
        self.assertIn("similarGroups", js)
        self.assertIn("Newest of ${g.n} similar files", js)
        app = (ROOT / "static" / "app.js").read_text()
        self.assertIn('fd.append("last_modified"', app)
        self.assertIn("labelFilter: () =>", app)

    def test_manager_catches_up_if_first_file_load_finished_early(self):
        # Regression: app.js's first /api/files load could finish before files-manager.js ran,
        # so the "nl:files-loaded" event was missed and the Files list stayed empty.
        app = (ROOT / "static" / "app.js").read_text()
        js = (ROOT / "static" / "files-manager.js").read_text()
        self.assertLess(app.index("window.NL.filesLoaded = true"), app.index('new CustomEvent("nl:files-loaded")'))
        self.assertIn("if (window.NL && window.NL.filesLoaded) refresh();", js)
