"""Regression tests for the medium-severity review findings on files, shares and the GitHub drive."""
import io
import json
import threading
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

import github_drive as GH
import server
import share_links
from tests import test_files_manager as _fm
from tests import test_fm_uploads as _up
from tests import test_github_drive as _gh
from tests import test_share_links as _sl

LOCAL = {"host": "127.0.0.1", "xff": None, "proto": None}


def run_all(*fns):
    errs = []

    def call(fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - reported by the caller
            errs.append(e)
    ts = [threading.Thread(target=call, args=(f,)) for f in fns]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return errs


def slow(real):
    """Widen the gap between load and save so that unserialized writers overlap."""
    def load(*a, **kw):
        out = real(*a, **kw)
        time.sleep(0.05)
        return out
    return load


class RegistryTests(_up.UploadBase):
    def setUp(self):
        super().setUp()
        for f in (server.TASKS_FILE, server.LABELS_FILE):
            f.unlink(missing_ok=True)
        server.ensure_dirs()

    def ok(self, *a, **kw):
        r = self.j(*a, **kw)
        self.assertEqual(r[0], 200, r[2])
        return r[2]

    def test_overlapping_file_writers_keep_every_change(self):
        with patch.object(server, "load_files", slow(server.load_files)):
            saves = [lambda i=i: self.ok("/api/files/save", {"name": f"n{i}.txt", "content": "x"}) for i in range(4)]
            errs = run_all(
                *saves,
                lambda: self.ok("/api/fm/rename", {"id": "aaa111", "name": "renamed.txt"}),
                lambda: self.ok("/api/files/pic222", {"labels": ["work"]}, method="PATCH"),
                lambda: self.ok("/api/fm/trash", {"ids": ["htm333"]}),
                lambda: server.sync_playground_to_files_registry("play.txt", 1))
        self.assertEqual(errs, [])
        files = server.load_files()
        by = {f["id"]: f for f in files}
        self.assertLessEqual({"n0.txt", "n1.txt", "n2.txt", "n3.txt", "play.txt"}, {f["name"] for f in files})
        self.assertEqual(by["aaa111"]["name"], "renamed.txt")
        self.assertEqual(by["pic222"]["labels"], ["work"])
        self.assertTrue(by["htm333"]["trashed_at"])

    def test_overlapping_task_and_label_writers(self):
        with patch.object(server, "load_tasks", slow(server.load_tasks)), \
                patch.object(server, "load_labels", slow(server.load_labels)):
            errs = run_all(*[lambda i=i: server.create_task(f"t{i}") for i in range(5)],
                           *[lambda i=i: self.ok("/api/labels", {"name": f"lab{i}"}) for i in range(5)])
        self.assertEqual(errs, [])
        self.assertEqual({t["title"] for t in server.load_tasks()}, {f"t{i}" for i in range(5)})
        self.assertLessEqual({f"lab{i}" for i in range(5)}, {l["id"] for l in server.load_labels()})

    def test_damaged_registry_is_never_overwritten(self):
        uid = self.start(size=3)
        self.assertEqual(self.raw(f"/api/fm/uploads/{uid}/chunk?offset=0", b"abc")[0], 200)
        whole = server.FILES_FILE.read_text()
        bad = whole[:40]
        server.FILES_FILE.write_text(bad)
        on_disk = {p for p in server.UPLOADS.rglob("*") if p.is_file()}
        for path, body, method in (("/api/files/save", {"name": "n.txt", "content": "x"}, "POST"),
                                   ("/api/files/aaa111", {"name": "z"}, "PATCH"),
                                   ("/api/files/aaa111", None, "DELETE"),
                                   ("/api/fm/trash", {"ids": ["aaa111"]}, "POST"),
                                   (f"/api/fm/uploads/{uid}/complete", {}, "POST")):
            st, _, js, _ = self.j(path, body, method=method)
            self.assertEqual((path, st, js.get("error")), (path, 503, "registry_unreadable"))
        self.assertEqual(server.FILES_FILE.read_text(), bad)
        self.assertEqual({p for p in server.UPLOADS.rglob("*") if p.is_file()}, on_disk)
        server.FILES_FILE.write_text(whole)
        self.ok(f"/api/fm/uploads/{uid}/complete", {})  # the upload was kept and can still finish

    def test_damaged_tasks_and_labels_are_never_overwritten(self):
        for f, change in ((server.TASKS_FILE, lambda: server.create_task("t")),
                          (server.LABELS_FILE, server.ensure_chatgpt_playground_label)):
            f.write_text('{"broken')
            with self.assertRaises(server.RegistryUnreadable):
                change()
            self.assertEqual(f.read_text(), '{"broken')

    def test_interrupted_write_keeps_the_old_registry(self):
        server.FILES_FILE.chmod(0o640)
        before = server.FILES_FILE.read_text()
        with patch.object(server.json, "dump", side_effect=OSError("disk full")), self.assertRaises(OSError):
            server.save_files([])
        self.assertEqual(server.FILES_FILE.read_text(), before)
        self.assertEqual(list(server.DATA.glob("files.json.tmp.*")), [])
        server.save_files([])
        self.assertEqual((server.load_files(), server.FILES_FILE.stat().st_mode & 0o777), ([], 0o640))


class FileServingTests(_up.UploadBase):
    def test_registered_copy_is_private(self):
        src = _fm._put("docs/note.md", b"note\n")
        st, _, js, _ = self.req("/api/files/register", "POST", {"path": str(src)}, **LOCAL)
        self.assertEqual(st, 200, js)
        copy = server.BASE / js["file"]["path"]
        self.assertEqual((copy.read_bytes(), copy.stat().st_mode & 0o777), (b"note\n", 0o600))

    def test_download_is_streamed(self):
        data = bytes(range(256)) * 10000  # more than one chunk
        _fm._put("data/files/a.txt", data)
        with patch.object(Path, "read_bytes", side_effect=AssertionError("read whole file")):
            for path in ("/api/fm/files/aaa111/download", "/api/files/aaa111/download"):
                st, hd, _, raw = self.req(path, cookie=self.owner)
                self.assertEqual((st, raw == data, dict(hd)["Content-Length"]), (200, True, str(len(data))))

    def test_failed_zip_does_not_open(self):
        real = zipfile.ZipInfo.from_file

        def from_file(p, arc):
            if arc == "pic.png":
                raise PermissionError(p)
            return real(p, arc)
        with patch.object(zipfile.ZipInfo, "from_file", from_file):
            st, _, _, raw = self.req("/api/fm/zip?ids=aaa111,pic222", cookie=self.owner)
        self.assertEqual(st, 200)
        self.assertIn(b"alpha", raw)
        self.assertFalse(zipfile.is_zipfile(io.BytesIO(raw)))


class GitHubTests(_gh.GHBase):
    def events(self):
        return [json.loads(x) for x in self.audit_text().splitlines()]

    def test_failed_zip_does_not_open(self):
        fake = _gh.DLFake()

        def broken(exc):
            def stream(path):
                if path.endswith("3" * 40):
                    if exc is None:
                        return io.BytesIO(b"A")  # shorter than the size GitHub listed
                    raise exc
                return fake.stream(path)
            return stream
        for exc, err in ((GH.GhErr(502, "github_unreachable"), "github_unreachable"),
                         (TimeoutError(), "TimeoutError"), (None, "github_truncated")):
            with patch.object(GH, "gh", fake), patch.object(GH, "gh_stream", broken(exc)):
                st, _, _, raw = self.g("/api/gh/zip?repo=johnshorttn/nullink&ref=main&paths=docs,README.md")
            self.assertEqual(st, 200)
            self.assertIn(b"README.md", raw)
            self.assertFalse(zipfile.is_zipfile(io.BytesIO(raw)))
            self.assertEqual((self.events()[-1]["event"], self.events()[-1]["err"]), ("zip_aborted", err))

    def test_commit_is_audited_when_pr_creation_fails(self):
        def refuse(*a):
            return 422, {"message": "No commits between"}

        def unreachable(*a):
            raise GH.GhErr(502, "github_unreachable")
        for fail, err in ((refuse, "No commits between"), (unreachable, "github_unreachable")):
            with patch.object(GH, "gh", lambda m, p, *a, **kw: fail() if p.endswith("/pulls") else self.fake(m, p, *a, **kw)):
                st, _, js, _ = self.g("/api/gh/commit", {
                    "repo": "johnshorttn/nullink", "branch": "main", "path": "README.md", "sha": _gh.SHA1,
                    "content": "hi\n", "message": "Update", "mode": "pr", "new_branch": "nullink/e1"})
            self.assertEqual((st, js["branch"], js["commit"], js["pr_error"]), (200, "nullink/e1", "c" * 40, err))
            self.assertNotIn("pr_url", js)
            self.assertEqual([(e["event"], e["commit"]) for e in self.events()[-2:]],
                             [("commit", "c" * 40), ("pr_failed", "c" * 40)])


class ShareLinkTests(_sl.ShareTests):
    def test_requester_name_cannot_leave_the_script(self):
        evil = "</script><script>alert(1)</script>&\u2028"
        _, url = share_links.create_link("demo.html", "owner", for_name=evil, for_email="a@x.io")
        st, _, _, raw = self.pg("/s/" + url.rsplit("/", 1)[1])
        self.assertEqual(st, 200)
        self.assertNotIn(b"<script>alert(1)", raw)
        text = raw.decode()
        literal = text[text.index("var who=") + len("var who="):].split(";\n", 1)[0]
        self.assertFalse(set("<>&\u2028") & set(literal))
        self.assertEqual(json.loads(literal), evil + " a@x.io")

    def test_only_opening_the_page_binds_the_link(self):
        lid, path = self.mklink()
        self.assertEqual(self.pg(path + "/status")[2], {"state": "unopened", "expires_at": None})
        self.assertEqual(self.pg(path + "/nope")[0], 404)
        self.assertEqual(self.pg(path + "/")[0], 404)
        self.assertEqual(self.pg(path, "POST", {})[0], 405)
        self.assertIsNone(share_links.load()["links"][lid]["first_open_at"])
        st, hdrs, _, _ = self.pg(path)
        self.assertEqual(st, 200)
        ck = self.devcookie(hdrs)
        self.assertEqual(self.pg(path + "/status", cookie=ck)[2]["state"], "ok")
        self.assertEqual(self.pg(path + "/status")[2]["state"], "other_device")


# The imported base class brings its own tests; they already run in test_share_links.
for _n in [n for n in dir(_sl.ShareTests) if n.startswith("test_")]:
    setattr(ShareLinkTests, _n, None)
