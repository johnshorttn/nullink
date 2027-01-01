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
from pathlib import Path
from unittest import mock

from nullaudit.api.readers import ReaderRegistry
from nullaudit.api.server import Api, check_audit, serve
from tests.nullaudit_helpers import Env

GATE = "test-gate-secret-not-real"
BOT_TOKEN = "bot-reader-token-for-tests"


class ApiBase(unittest.TestCase):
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
        self.readers = ReaderRegistry(None, known_bots=["morc", "forge", "jinx"])  # nobody ticked
        self.api = Api(self.env.store, GATE, {hashlib.sha256(BOT_TOKEN.encode()).hexdigest(): "morc"},
                       audit_submit=submit, tag_store=self.env.store, keepalive_sec=0.5, stream_max_sec=10,
                       readers=self.readers)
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
        self.api.stream_max_sec = 0  # let any SSE handler thread finish before the DB is closed
        if getattr(self, "_streamed", False):
            time.sleep(0.7)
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


    def _sse(self, path, headers=None, want=1, timeout=6):
        self._streamed = True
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


class ApiTests(ApiBase):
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
        self.readers.set_allowed("morc", True, "john")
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
        self.assertEqual(self.req("/api/v1/events?q=other", who="bot")[0], 503)  # an identical retry too
        for _ in range(2):
            st, js = self.req("/api/v1/stream", who="bot")  # a JSON refusal, no stream data
            self.assertEqual((st, js["error"]), (503, "read_not_recorded"))
        self.assertEqual(self.req("/api/v1/events?q=other", who="john")[0], 200)
        self.audit_ok = True
        count = lambda: len(self.env.store.query({"action_prefix": "audit.read.", "q": "other", "actor": "morc"})["items"])
        self.assertEqual(count(), 0)
        for _ in range(2):  # recorded once, then deduplicated
            self.assertEqual(self.req("/api/v1/events?q=other", who="bot")[0], 200)
            self.assertEqual(count(), 1)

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
        self.assertEqual(json.loads(lines[-1]), {"verification": "entry hashes ok", "count": 2, "truncated": False,
                                                 "next_cursor": None})
        self.assertEqual(len(lines), 3)
        st, js = self.req("/api/v1/servers")
        main = [s for s in js["servers"] if s["server_id"] == "main-vps"][0]
        self.assertEqual(main["host"]["tailscale_ip"], "100.64.0.9")
        st, js = self.req("/api/v1/tags")
        self.assertIn("job:j12", {t["tag"] for t in js["tags"]})
        st, js = self.req("/api/v1/integrity")
        self.assertTrue(js["recent_check"]["ok"])

    def test_sse_stream_pushes_new_entries_and_resumes(self):
        self.readers.set_allowed("morc", True, "john")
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

    def _bot_sse(self, path):
        return self._sse(path, {"X-Nullaudit-User": "morc", "X-Nullaudit-Kind": "editor"})

    def test_revoking_a_bot_closes_its_open_stream(self):
        self.readers.set_allowed("morc", True, "john")
        head = self.env.store.central_head()[0]
        s = self._bot_sse(f"/api/v1/stream?since={head}")
        self.a.submit({"action": "job.started", "actor_id": "codex", "summary": "before revoke"})
        self.a.ship_once()
        ids, buf = self._read_ids(s, 1)
        self.assertIn(b"before revoke", buf)
        self.readers.set_allowed("morc", False, "john")
        self.a.submit({"action": "job.started", "actor_id": "codex", "summary": "after revoke"})
        self.a.ship_once()
        rest, start = b"", time.time()
        while chunk := s.recv(65536):  # b"" = closed by the server
            rest += chunk
        s.close()
        self.assertLess(time.time() - start, 4)  # well before stream_max_sec
        self.assertNotIn(b"after revoke", rest)

    def test_reader_changes_show_by_default_in_list_and_stream(self):
        head = self.env.store.central_head()[0]
        for allowed in (True, False):
            self.assertEqual(self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": allowed})[0], 200)
        actions = [i["sections"]["what"]["action"] for i in self.req("/api/v1/events")[1]["items"]]
        self.assertIn("audit.readers.grant", actions)
        self.assertIn("audit.readers.revoke", actions)
        self.assertFalse([a for a in actions if a.startswith("audit.read.")])
        s = self._sse(f"/api/v1/stream?since={head}")
        _ids, buf = self._read_ids(s, 2)
        s.close()
        self.assertIn(b"audit.readers.grant", buf)
        self.assertIn(b"audit.readers.revoke", buf)
        self.assertNotIn(b"audit.read.", buf)

    def test_edited_columns_are_shown_as_broken_everywhere(self):
        eid = self.req("/api/v1/events?action=file.commit")[1]["items"][0]["event_id"]
        seq = self.env.store.get_event(event_id=eid)["ingest_seq"]
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_upd")
        db.execute("UPDATE events SET summary='forged', details='{}' WHERE event_id=?", (eid,))
        integ = self.req(f"/api/v1/events/{eid}")[1]["sections"]["integrity"]
        self.assertEqual((integ["ok"], integ["status"]), (False, "broken (columns edited: summary, details)"))
        self.assertFalse(self.req("/api/v1/events?action=file.commit")[1]["items"][0]["sections"]["integrity"]["ok"])
        rows = {r["event_id"]: r["integrity_ok"] for r in self.req("/api/v1/events?view=rows")[1]["items"]}
        self.assertFalse(rows.pop(eid))
        self.assertTrue(rows and all(rows.values()))
        check = self.req("/api/v1/integrity")[1]["recent_check"]
        self.assertEqual((check["ok"], check["broken_at"]), (False, seq))
        self.assertIn(f"# entry broken at seq {seq}".encode(), self.req("/api/v1/export?format=csv&job_id=J12")[1])
        s = self._sse(f"/api/v1/stream?since={seq - 1}")
        _ids, buf = self._read_ids(s, 1)
        s.close()
        self.assertIn(b'"integrity_ok": false', buf)

    def test_export_reports_truncation_and_resumes(self):
        export = lambda q="": self.req("/api/v1/export?" + q)[1].decode().strip().split("\n")
        with mock.patch("nullaudit.api.server.EXPORT_MAX_ROWS", 2):
            first = export()
            end = json.loads(first[-1])
            self.assertEqual((end["verification"], end["count"], end["truncated"]), ("chain ok", 2, True))
            csv_text = self.req("/api/v1/export?format=csv")[1].decode()
            self.assertIn(f"# truncated: true; next_cursor: {end['next_cursor']}", csv_text)
        rest = export("cursor=" + end["next_cursor"])
        self.assertEqual(json.loads(rest[0])["server_seq"], 3)
        self.assertEqual(json.loads(rest[-1])["verification"], "chain ok")
        self.assertFalse(json.loads(rest[-1])["truncated"])
        self.assertEqual(self.req("/api/v1/export?cursor=junk")[0], 400)

    def test_unfiltered_export_detects_deleted_entries(self):
        last = lambda q="": json.loads(self.req("/api/v1/export?" + q)[1].decode().strip().split("\n")[-1])["verification"]
        self.assertEqual(last(), "chain ok")
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_del")
        head = self.env.store.central_head()[0]
        db.execute("DELETE FROM events WHERE ingest_seq=?", (head,))  # the tail, chain_head left behind
        self.assertEqual(self.api.export({}, "ndjson")[0].decode().strip().split("\n")[-1].count(f"broken at seq {head}"), 1)
        db.execute("DELETE FROM events WHERE ingest_seq=2")
        self.assertIn("chain broken at seq 2", self.api.export({}, "ndjson")[0].decode())
        self.assertEqual(last("job_id=J12"), "entry hashes ok")  # a filtered export never claims the chain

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


class BotAccessTests(ApiBase):
    """Bot read allowlist + the administrator-only 'Bot access' screen (John, 8:41 PM ET)."""

    def grants(self, action):
        return self.env.store.query({"action_prefix": action, "include_reads": True})["items"]

    def test_default_is_no_bot_access_on_every_read_path(self):
        eid = self.req("/api/v1/events?q=handoff")[1]["items"][0]["event_id"]
        for path in ("/api/v1/events", f"/api/v1/events/{eid}", "/api/v1/jobs/J12/timeline", "/api/v1/actors/cursor/events",
                     "/api/v1/days/2026-12-09", "/api/v1/servers", "/api/v1/tags", "/api/v1/integrity",
                     "/api/v1/export", "/api/v1/stream", "/", "/app.js", "/app.css"):
            st, body = self.req(path, who="bot")
            self.assertEqual(st, 403, path)
            self.assertEqual(body["error"], "bot_not_allowed", path)
        # the refusal is itself audited and the bot shows up on the screen, unticked
        denied = self.grants("audit.access.denied")
        self.assertTrue(denied and denied[0]["actor_id"] == "morc" and denied[0]["result"] == "denied")
        listing = {b["bot"]: b for b in self.req("/api/v1/admin/readers")[1]["bots"]}
        self.assertFalse(listing["morc"]["allowed"])
        self.assertTrue(listing["morc"]["last_denied_at"])
        # John (administrator) is never subject to the list
        self.assertEqual(self.req("/api/v1/events")[0], 200)

    def test_admin_ticks_and_unticks_a_bot(self):
        st, js = self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": True})
        self.assertEqual((st, js["ok"], js["changed"]), (200, True, True))
        self.assertTrue({b["bot"]: b for b in js["bots"]}["morc"]["allowed"])
        self.assertFalse({b["bot"]: b for b in js["bots"]}["forge"]["allowed"])  # other bots stay unticked
        self.assertEqual(self.req("/api/v1/events?q=handoff", who="bot")[0], 200)  # checked bot allowed
        st, js = self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": False})
        self.assertTrue(js["changed"])
        self.assertEqual(self.req("/api/v1/events?q=handoff", who="bot")[0], 403)  # unchecked again: denied

    def test_change_is_audited_who_which_bot_old_new_when(self):
        self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": True})
        self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": True})  # no-op: no new event
        self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": False})
        g, r = self.grants("audit.readers.grant"), self.grants("audit.readers.revoke")
        self.assertEqual((len(g), len(r)), (1, 1))
        ev = self.req(f"/api/v1/events/{g[0]['event_id']}")[1]
        self.assertEqual(ev["sections"]["who"]["actor"], "john")
        d = ev["sections"]["details"]
        self.assertEqual((d["bot"], d["old"], d["new"], d["changed_by"]), ("morc", "no access", "allowed", "john"))
        self.assertRegex(d["changed_at"], r"^\d{4}-\d\d-\d\dT")
        self.assertTrue(ev["sections"]["when"])
        d2 = self.req(f"/api/v1/events/{r[0]['event_id']}")[1]["sections"]["details"]
        self.assertEqual((d2["old"], d2["new"]), ("allowed", "no access"))
        self.assertIn("user-management", ev["tags"])

    def test_change_refused_when_it_cannot_be_audited(self):
        self.audit_ok = False
        st, js = self.req("/api/v1/admin/readers", "POST", body={"bot": "morc", "allowed": True})
        self.assertEqual((st, js["error"]), (503, "audit_unavailable"))
        self.assertFalse(self.readers.is_allowed("morc"))

    def test_only_john_can_view_or_change(self):
        self.readers.set_allowed("morc", True, "john")  # an allowed bot is still not an administrator
        flags = lambda: [(b["bot"], b["allowed"]) for b in self.readers.listing()]
        before = flags()
        for who in ("bot",):
            self.assertEqual(self.req("/api/v1/admin/readers", who=who)[1]["error"], "admin_only")
            self.assertEqual(self.req("/admin/readers", who=who)[0], 403)
            self.assertEqual(self.req("/admin/readers.js", who=who)[0], 403)
            st, js = self.req("/api/v1/admin/readers", "POST", who=who, body={"bot": "forge", "allowed": True})
            self.assertEqual((st, js["error"]), (403, "admin_only"))
        # gate says "editor" for a Nullink bearer; a forged admin header without the gate secret is 401
        ed = {"X-Nullaudit-Gate": GATE, "X-Nullaudit-User": "forge", "X-Nullaudit-Kind": "editor"}
        self.assertEqual(self.req("/api/v1/admin/readers", "POST", who=None, headers=ed,
                                  body={"bot": "forge", "allowed": True})[0], 403)
        self.assertEqual(self.req("/api/v1/admin/readers", "POST", who="badgate", body={"bot": "forge", "allowed": True})[0], 401)
        self.assertEqual(self.req("/api/v1/admin/readers", who=None)[0], 401)
        self.assertEqual(flags(), before)
        self.assertTrue(self.grants("audit.access.denied"))

    def test_unticked_bot_cannot_use_the_admin_screen_or_anything(self):
        st, js = self.req("/api/v1/admin/readers", "POST", who="bot", body={"bot": "morc", "allowed": True})
        self.assertEqual((st, js["error"]), (403, "bot_not_allowed"))
        self.assertFalse(self.readers.is_allowed("morc"))

    def test_validation_and_unknown_bot(self):
        post = lambda b: self.req("/api/v1/admin/readers", "POST", body=b)
        self.assertEqual(post({"bot": "nobody-here", "allowed": True})[0], 404)
        self.assertEqual(post({"bot": "morc", "allowed": "yes"})[0], 400)
        self.assertEqual(post({"bot": "../x", "allowed": True})[0], 400)
        self.assertEqual(post({"bot": "john", "allowed": True})[0], 400)

    def test_screen_is_served_to_john_with_one_checkbox_per_bot(self):
        st, html = self.req("/admin/readers")
        self.assertEqual(st, 200)
        self.assertIn(b"Bot access", html)
        self.assertIn(b"Not deployed", html)
        st, js = self.req("/admin/readers.js")
        self.assertIn(b'type="checkbox"', js)
        self.assertIn(b"/admin/readers", js.replace(b"api/v1", b""))

    def test_state_persists_in_a_private_file_and_fails_closed(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "r", "bot-readers.json")
        r1 = ReaderRegistry(p, ["morc"])
        r1.set_allowed("morc", True, "john")
        self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        self.assertTrue(ReaderRegistry(p, ["morc"]).is_allowed("morc"))
        open(p, "w").write("{not json")
        self.assertFalse(ReaderRegistry(p, ["morc"]).is_allowed("morc"))
        self.assertFalse(ReaderRegistry(os.path.join(d, "missing.json"), ["morc"]).is_allowed("morc"))
        self.assertFalse(Api(self.env.store).readers.is_allowed("morc"))  # default Api: nobody

    def test_postgres_disconnect_returns_503(self):
        try:
            import psycopg
        except ImportError:
            self.skipTest("psycopg not installed")
        from nullaudit.collector.store import StoreUnavailable

        orig = self.api.store.servers_overview

        def driver_down():
            raise psycopg.OperationalError("the connection is closed")

        def unavailable():
            raise StoreUnavailable(2)

        try:
            self.api.store.servers_overview = driver_down
            self.assertEqual(self.req("/api/v1/servers"), (503, {"error": "store_unavailable"}))
            self.api.store.servers_overview = unavailable
            self.assertEqual(self.req("/api/v1/servers"), (503, {"error": "store_unavailable"}))
        finally:
            self.api.store.servers_overview = orig
        self.assertEqual(self.req("/api/v1/servers")[0], 200)


class DeployTests(unittest.TestCase):
    def test_api_unit_can_reach_the_agent_socket(self):
        unit = (Path(__file__).resolve().parent.parent / "nullaudit/deploy/nullaudit-api.service").read_text()
        self.assertRegex(unit, r"(?m)^SupplementaryGroups=nullaudit-agent$")
        self.assertRegex(unit, r"(?m)^ExecStartPre=-.*nullaudit\.api\.server .*--check-audit$")

    def test_check_audit_submits_through_the_socket(self):
        from nullaudit.agent.socket_server import serve as serve_socket
        env = Env()
        self.addCleanup(env.close)
        agent = env.agent("main-vps")
        path = str(env.dir / "agent.sock")
        with self.assertLogs("nullaudit.api", level="ERROR"):
            self.assertEqual(check_audit({"agent_socket": path}), 1)
        srv = serve_socket(agent, path)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(check_audit({"agent_socket": path}), 0)
        self.assertIn("audit.api.selfcheck", agent.spool.pending(1)[0]["canonical"])


if __name__ == "__main__":
    unittest.main()
