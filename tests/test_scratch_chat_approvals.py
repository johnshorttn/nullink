"""Scratch accept must match the open file, chat cursor must not skip messages (node harness),
and the job queue approvals page must have properly closed script tags."""
import json
import unittest
from html.parser import HTMLParser

import server
from tests.test_files_manager import FMBase, _put, _seed
from tests.test_fm_sort import NODE, ROOT, run_node


@unittest.skipUnless(NODE, "node not installed")
class AppJsTests(unittest.TestCase):
    def test_scratch_and_chat_cursor(self):
        r = run_node(NODE, str(ROOT / "tests" / "js" / "app_scratch_chat_test.js"),
                     capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class AcceptScratchTests(FMBase):
    def setUp(self):
        super().setUp()
        server.SCRATCH.mkdir(parents=True, exist_ok=True)
        _put("data/files/b.txt", b"bravo\n")
        _seed([{"id": "aaa111", "name": "a.txt", "path": "data/files/a.txt", "labels": ["inbox"], "size": 6},
               {"id": "bbb222", "name": "b.txt", "path": "data/files/b.txt", "labels": ["inbox"], "size": 6}])

    def text(self, name):
        return (server.BASE / "data/files" / name).read_text()

    def preview(self, content, fid=None, name="a.txt"):
        st, _, js, _ = self.j("/api/files/preview", {"content": content, "file_id": fid, "name": name})
        self.assertEqual(st, 200, js)
        return js["scratch"]["scratch_id"]

    def accept(self, sid, **body):
        st, _, js, _ = self.j("/api/files/accept-scratch", {"scratch_id": sid, "write_through": True, **body})
        return st, js

    def test_other_file_rejected_and_untouched(self):
        sid = self.preview("from A\n", "aaa111")
        st, js = self.accept(sid, file_id="bbb222")
        self.assertEqual((st, js["error"]), (409, "scratch_file_mismatch"))
        self.assertEqual((self.text("a.txt"), self.text("b.txt")), ("alpha\n", "bravo\n"))
        meta = json.loads((server.SCRATCH / f"{sid}-meta.json").read_text())
        self.assertNotIn("accepted_at", meta)

    def test_unlinked_scratch_cannot_overwrite_a_file(self):
        sid = self.preview("snippet\n")
        self.assertEqual(self.accept(sid, file_id="bbb222")[0], 409)
        self.assertEqual(self.text("b.txt"), "bravo\n")

    def test_matching_or_omitted_file_id_writes(self):
        for body in ({"file_id": "aaa111"}, {}):
            sid = self.preview(f"new {body}\n", "aaa111")
            st, js = self.accept(sid, **body)
            self.assertEqual((st, js["file"]["id"]), (200, "aaa111"))
            self.assertEqual(self.text("a.txt"), f"new {body}\n")

    def test_new_file_saved_after_preview_can_be_accepted(self):
        sid = self.preview("draft\n", name="new.txt")
        st, _, js, _ = self.j("/api/files/save", {"content": "draft\n", "name": "new.txt", "scratch_id": sid})
        self.assertEqual(st, 200, js)
        st, js = self.accept(sid, file_id=js["file"]["id"])
        self.assertEqual(st, 200, js)

    def test_accept_as_new_file_can_be_accepted_again(self):
        sid = self.preview("draft\n", name="new2.txt")
        st, js = self.accept(sid)
        self.assertEqual(st, 200, js)
        fid = js["file"]["id"]
        st, js = self.accept(sid, file_id=fid)
        self.assertEqual((st, js["file"]["id"]), (200, fid))


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.opened, self.closed, self.inline = [], [], ""
        self._in = False

    def handle_starttag(self, tag, attrs):
        self.opened.append(tag)
        self._in = tag == "script"

    def handle_endtag(self, tag):
        self.closed.append(tag)
        self._in = False

    def handle_data(self, data):
        if self._in:
            self.inline += data


class ApprovalsPageTests(unittest.TestCase):
    def test_script_tag_closed_and_document_complete(self):
        html = (server.STATIC / "jobq-approvals.html").read_text()
        self.assertIn('<script src="/jobq-approvals.js"></script>', html)
        self.assertNotIn("<\\/", html)
        p = _Tags()
        p.feed(html)
        p.close()
        self.assertEqual((p.opened.count("script"), p.closed.count("script")), (1, 1))
        self.assertEqual(p.inline, "")
        self.assertEqual(p.closed[-2:], ["body", "html"])


if __name__ == "__main__":
    unittest.main()
