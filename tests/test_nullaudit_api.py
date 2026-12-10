"""NullAudit read API: auth (gate secret / bot reader tokens), search + tag filters, sectioned
cards with full details, bot reads audited and read-only, John-only manual tags, SSE stream with
Last-Event-ID resume, export, integrity, and the optional viewer's static files."""
import hashlib
import http.client
import json
import socket
import time
import unittest
import urllib.parse

from nullaudit.api.server import Api, serve
from tests.nullaudit_helpers import Env

GATE = "test-gate-secret-not-real"
BOT_TOKEN = "bot-reader-token-for-tests"


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.a = self.env.agent("main-vps")
        self.env.collector.internal = self.env.agent("collector")
        self.audit_ok = True

        def submit(ev):
            if not self.audit_ok:
                return {"ok": False, "error": "down"}
            r = self.a.submit(ev)
            self.a.ship_once()
            return {"ok": True, **r}
        self.api = Api(self.env.store, GATE, {hashlib.sha256(BOT_TOKEN.encode()).hexdigest(): "morc"},
                       audit_submit=submit, tag_store=self.env.store, keepalive_sec=0.5, stream_max_sec=10)
        self.srv = serve(self.api, "127.0.0.1", 0)
        self.port = self.srv.server_address[1]
        msg = "Morc: the Firebase steps are ready. Full text is kept. key ghp_" + "Z" * 4 + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        for ev in [
            {"action": "job.handoff", "actor_id": "relay", "actor_kind": "relay", "identity_source": "relay_internal",
             "job_id": "J12", "project": "nbis", "reason": "codex hit plan limit", "result": "ok",
             "summary": "Relay handed J12 from Codex to Cursor", "details": {"from": "codex", "to": "cursor"}},
            {"action": "file.commit", "actor_id": "cursor", "identity_source": "a2a_token", "job_id": "J12",
             "project": "nbis", "result": "ok", "summary": "Cursor committed 3 files",
             "details": {"commit": "9c86671", "added": 1, "modified": 2, "deleted": 0, "repo": "johnshorttn/nbis"}},
            {"action": "council.message.user", "actor_id": "morc", "identity_source": "unverified",
             "summary": "Morc posted in Council", "details": {"text": msg}},
            {"action": "vault.delete", "actor_id": "jinx", "identity_source": "a2a_token", "result": "denied",
             "summary": "Jinx tried to delete a vault item"},
        ]:
            self.a.submit(ev)
        self.a.ship_once()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.env.close()

    def req(self, path, method="GET", who="john", body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(headers or {})
        if who == "john":
            h.update({"X-Nullaudit-Gate": GATE, "X-Nullaudit-User": "john", "X-Nullaudit-Kind": "admin"})
        elif who == "bot":
            h["Authorization"] = "Bearer " + BOT_TOKEN
        elif who == "badgate":
            h.update({"X-Nullaudit-Gate": "wrong", "X-Nullaudit-User": "john", "X-Nullaudit-Kind": "admin"})
        if body is not None:
            body = json.dumps(body)
            h["Content-Type"] = "application/json"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        try:
            return r.status, json.loads(data)
        except ValueError:
            return r.status, data

    def test_auth_required(self):
        self.assertEqual(self.req("/api/v1/events", who=None)[0], 401)
        self.assertEqual(self.req("/api/v1/events", who="badgate")[0], 401)
        self.assertEqual(self.req("/", who=None)[0], 401)

    def test_search_filters_and_sections(self):
        st, js = self.req("/api/v1/events?q=plan+limit")
        self.assertEqual(st, 200)
        self.assertEqual([c["sections"]["what"]["action"] for c in js["items"]], ["job.handoff"])
        c = js["items"][0]["sections"]
        for k in ("summary", "who", "what", "when", "where", "why", "result", "job", "integrity", "raw"):
            self.assertIn(k, c, k)
        self.assertEqual(c["who"]["kind"], "relay")
        self.assertRegex(c["when"]["et"], r"(EST|EDT)$")
        self.assertEqual(c["where"]["server"], "main-vps")
        self.assertEqual(c["where"]["hostname"], "main-vps.test")
        self.assertEqual(c["integrity"]["status"], "ok")
        # tag filters (AND) and field filters
        st, js = self.req("/api/v1/events?tag=job:j12&tag=who:cursor")
        self.assertEqual([i["sections"]["what"]["action"] for i in js["items"]], ["file.commit"])
        self.assertEqual(js["items"][0]["sections"]["changes"]["commit"], "9c86671")
        st, js = self.req("/api/v1/events?actor=jinx&destructive=1")
        self.assertEqual(len(js["items"]), 1)
        self.assertIn("destructive", js["items"][0]["sections"]["flags"])
        st, js = self.req("/api/v1/jobs/J12/timeline")
        self.assertEqual([i["sections"]["what"]["action"] for i in js["items"]], ["job.handoff", "file.commit"])
        today = time.strftime("%Y-%m-%d")
        st, js = self.req(f"/api/v1/events?from={today}&to={today}&action_prefix=council.")
        self.assertEqual(st, 200)

    def test_full_message_in_details_with_secret_removed(self):
        st, js = self.req("/api/v1/events?action=council.message.user")
        d = js["items"][0]["sections"]["details"]["text"]
        self.assertIn("Morc: the Firebase steps are ready. Full text is kept.", d)
        self.assertNotIn("a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", json.dumps(js))
        self.assertIn("redacted", js["items"][0]["tags"])

    def test_cursor_pagination(self):
        st, p1 = self.req("/api/v1/events?limit=2")
        st, p2 = self.req("/api/v1/events?limit=2&cursor=" + p1["next_cursor"])
        s1 = {i["ingest_seq"] for i in p1["items"]}
        s2 = {i["ingest_seq"] for i in p2["items"]}
        self.assertFalse(s1 & s2)
        self.assertTrue(all(a > b for a in s1 for b in s2))

    def test_one_event_and_tamper_shown(self):
        st, js = self.req("/api/v1/events?action=file.commit")
        eid = js["items"][0]["event_id"]
        st, card = self.req(f"/api/v1/events/{eid}")
        self.assertTrue(card["sections"]["integrity"]["ok"])
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_upd")
        db.execute("UPDATE events SET canonical=replace(canonical,'3 files','9 files') WHERE event_id=?", (eid,))
        st, card = self.req(f"/api/v1/events/{eid}")
        self.assertFalse(card["sections"]["integrity"]["ok"])
        st, integ = self.req("/api/v1/integrity")
        self.assertFalse(integ["recent_check"]["ok"])

    def test_bot_reads_are_read_only_and_audited(self):
        st, js = self.req("/api/v1/events?q=handoff", who="bot")
        self.assertEqual(st, 200)
        self.assertTrue(js["items"])
        reads = self.env.store.query({"action_prefix": "audit.read"})["items"]
        self.assertTrue(any(r["actor_id"] == "morc" and r["actor_kind"] == "editor" for r in reads))
        eid = js["items"][0]["event_id"]
        self.assertEqual(self.req(f"/api/v1/events/{eid}/tags", "POST", who="bot", body={"tag": "x"})[0], 403)
        self.assertEqual(self.req(f"/api/v1/events/{eid}/tags/x", "DELETE", who="bot")[0], 403)
        self.assertEqual(self.req("/api/v1/events", "PUT", who="bot")[0], 405)
        # if the read cannot be recorded, a bot read is refused (fail closed)
        self.audit_ok = False
        self.assertEqual(self.req("/api/v1/events?q=other", who="bot")[0], 503)
        self.assertEqual(self.req("/api/v1/events?q=other", who="john")[0], 200)

    def test_john_manual_tags_are_audited(self):
        st, js = self.req("/api/v1/events?action=vault.delete")
        eid = js["items"][0]["event_id"]
        st, r = self.req(f"/api/v1/events/{eid}/tags", "POST", body={"tag": "review-later"})
        self.assertEqual((st, r["added"]), (200, True))
        st, js = self.req("/api/v1/events?tag=review-later")
        self.assertEqual(len(js["items"]), 1)
        self.assertEqual(self.req(f"/api/v1/events/{eid}/tags", "POST", body={"tag": "Bad Tag!"})[0], 400)
        st, r = self.req(f"/api/v1/events/{eid}/tags/review-later", "DELETE")
        self.assertTrue(r["removed"])
        self.assertEqual(self.req("/api/v1/events?tag=review-later")[1]["items"], [])
        acts = [i["action"] for i in self.env.store.query({"action_prefix": "tag."})["items"]]
        self.assertEqual(sorted(acts), ["tag.add", "tag.remove"])
        with self.assertRaises(Exception):
            self.env.store.db.execute("DELETE FROM event_tags")

    def test_export_servers_tags_integrity(self):
        st, body = self.req("/api/v1/export?format=ndjson&job_id=J12")
        lines = body.decode().strip().split("\n")
        self.assertEqual(json.loads(lines[-1])["verification"], "chain ok")
        self.assertEqual(len(lines), 3)
        st, js = self.req("/api/v1/servers")
        main = [s for s in js["servers"] if s["server_id"] == "main-vps"][0]
        self.assertEqual(main["host"]["tailscale_ip"], "100.64.0.9")
        st, js = self.req("/api/v1/tags")
        self.assertIn("job:j12", {t["tag"] for t in js["tags"]})
        st, js = self.req("/api/v1/integrity")
        self.assertTrue(js["recent_check"]["ok"])

    def _sse(self, path, headers=None, want=1, timeout=6):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        h = {"X-Nullaudit-Gate": GATE, "X-Nullaudit-User": "john", "X-Nullaudit-Kind": "admin", **(headers or {})}
        s.sendall((f"GET {path} HTTP/1.1\r\nHost: x\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
        return s

    def _read_ids(self, s, want, timeout=6):
        buf, ids, end = b"", [], time.time() + timeout
        while len(ids) < want and time.time() < end:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            ids = [int(x) for x in __import__("re").findall(rb"\nid: (\d+)\n", buf)]
        return ids, buf

    def test_sse_stream_pushes_new_entries_and_resumes(self):
        head = self.env.store.central_head()[0]
        s = self._sse(f"/api/v1/stream?since={head}")
        time.sleep(0.3)
        self.a.submit({"action": "job.started", "actor_id": "codex", "job_id": "J13", "summary": "Codex started J13"})
        self.a.ship_once()
        ids, buf = self._read_ids(s, 1)
        s.close()
        self.assertIn(b"text/event-stream", buf)
        self.assertTrue(ids and ids[0] > head, buf[:400])
        self.assertIn(b"Codex started J13", buf)
        self.assertNotIn(b"audit.read", buf.split(b"\r\n\r\n", 1)[1])
        # resume: Last-Event-ID replays what was missed
        s = self._sse("/api/v1/stream", {"Last-Event-ID": str(head)})
        ids2, buf2 = self._read_ids(s, 1)
        s.close()
        self.assertIn(ids[0], ids2)

    def test_optional_viewer_static(self):
        st, html = self.req("/")
        self.assertEqual(st, 200)
        self.assertIn(b"NullAudit", html)
        self.assertIn(b"Not deployed", html)
        st, js = self.req("/app.js")
        for sec in (b'"who"', b'"what"', b'"when"', b'"where"', b'"why"', b'"result"', b'"job"', b'"changes"',
                    b'"flags"', b'"integrity"', b"EventSource", b"visibilitychange"):
            self.assertIn(sec, js)
        st, css = self.req("/app.css")
        self.assertIn(b"::-webkit-scrollbar", css)
        self.assertIn(b"overflow-x:scroll", css)


if __name__ == "__main__":
    unittest.main()
