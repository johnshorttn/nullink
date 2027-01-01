"""chatgpt-end-watch: the watcher and control_api.py are separate processes sharing one state file."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "scripts" / "chatgpt-end-watch"
spec = importlib.util.spec_from_file_location("chatgpt_end_watch", SRC / "chatgpt_end_watch.py")
ew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ew)


class StateStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state.json"

    def test_stop_during_another_stores_update_is_kept(self):
        """Two stores share no threading lock, like two processes."""
        watcher, control = ew.StateStore(self.path), ew.StateStore(self.path)
        watcher.update(armed=True)
        stop = threading.Thread(target=control.update, kwargs={"armed": False})
        real = watcher.read

        def read_then_stop():
            data = real()
            stop.start()
            stop.join(0.3)  # without a file lock Stop completes here and is then overwritten
            return data

        with patch.object(watcher, "read", read_then_stop):
            watcher.update(after_id=7)
        stop.join(10)
        self.assertFalse(stop.is_alive())
        state = control.read()
        self.assertEqual((state["armed"], state["after_id"]), (False, 7))

    def test_concurrent_processes_lose_no_updates(self):
        ew.StateStore(self.path)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path\n"
                "from chatgpt_end_watch import StateStore\n"
                "s = StateStore(Path(sys.argv[2]))\n"
                "for i in range(100): s.update(**{sys.argv[3] + str(i): i})\n")
        procs = [subprocess.Popen([sys.executable, "-B", "-c", code, str(SRC), str(self.path), name]) for name in "abc"]
        self.assertEqual([p.wait(60) for p in procs], [0, 0, 0])
        state = json.loads(self.path.read_text())
        self.assertEqual(sum(f"{n}{i}" in state for n in "abc" for i in range(100)), 300)
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ["state.json", "state.lock"])


if __name__ == "__main__":
    unittest.main()
