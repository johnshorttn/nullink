"""Decision 8 (John, 8:45 PM ET): the Caddy access-log URI is stored INTACT for John only; everyone else
(bots included) gets the redacted copy; a bot may request ONE full entry, only John approves, grants expire,
and every request/approval/denial/expiry/view is an audit event. The intact text must not leak anywhere else."""
import hashlib
import json
import logging
import time
import unittest

from nullaudit.api.fullaccess import FullAccessRegistry
from nullaudit.event import normalize
from nullaudit.legacy.adapters import adapt
from nullaudit.redact import Redactor, sanitize_url
from tests.test_nullaudit_api import BOT_TOKEN, GATE, ApiBase

TOKEN = "T0pS3cretTokenValue99"          # a secret that must never leak
CODE = "c0de-9981-unique"
SQLI = "' OR 1=1; DROP TABLE users;--"
RAW_URI = f"/audit/api/v1/events?q=donna&tag=login&token={TOKEN}"
RAW_URI2 = f"/search?q=1%27%20UNION%20SELECT%20user,pass%20FROM%20users--&auth={SQLI}&code={CODE}&page=2"
FORGE_TOKEN = "forge-reader-token-for-tests"


def caddy(uri, ts=1796867000.5, ip="203.0.113.7", status=200):
    return {"level": "info", "ts": ts, "logger": "http.log.access.log0", "msg": "handled request",
            "request": {"remote_ip": ip, "client_ip": ip, "proto": "HTTP/2.0", "method": "GET", "host": "nullverse.cloud",
                        "uri": uri, "headers": {"User-Agent": ["curl/8"], "Authorization": ["Bearer zzzzzzzzzzzzzzzz"],
                                                "Cookie": ["sid=cookie-secret-123"]}},
            "duration": 0.012, "size": 100, "status": status}


class UrlRedactionTests(unittest.TestCase):
    def test_whole_query_kept_secret_keys_stripped(self):
        self.assertEqual(sanitize_url(RAW_URI),
                         "/audit/api/v1/events?q=donna&tag=login&token=«redacted»")
        out = sanitize_url("/x?access_token=a&api_key=b&apikey=c&API-KEY=d&Password=e&client_secret=f&code=g&sig=h&auth=i"
                           "&Key=j&author=donna&page=2&q=hello%20world")
        for k in ("access_token", "api_key", "apikey", "API-KEY", "Password", "client_secret", "code", "sig", "auth", "Key"):
            self.assertIn(f"{k}=«redacted»", out)
        self.assertIn("author=donna&page=2&q=hello%20world", out)  # other values kept as-is

    def test_encoded_keys_values_fragments_and_paths(self):
        self.assertIn("%74oken=«redacted»", sanitize_url("/x?%74oken=abc123"))
        self.assertIn("to%6Ben2=«redacted»", sanitize_url("/x?to%6Ben2=abc123"))
        self.assertEqual(sanitize_url("/cb?state=ok#access_token=abc&x=1"), "/cb?state=ok#access_token=«redacted»&x=1")
        self.assertNotIn("ghp_", sanitize_url("/r/ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + "/x"))
        self.assertNotIn("abcdefghijkl", sanitize_url("/reset/abcdefghijkl/x"))
        self.assertNotIn("sidvalue", sanitize_url("/a;jsessionid=1;sid=sidvalue/b"))
        self.assertNotIn("pw123", sanitize_url("https://user:pw123@host/p?a=1"))
        nested = sanitize_url("/x?redirect=https%3A%2F%2Fa.b%2F%3Ftoken%3Dxyz123456&q=1")
        self.assertNotIn("xyz123456", nested)
        self.assertIn("q=1", nested)
        self.assertNotIn("eyJhbGci", sanitize_url("/a?x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0"))

    def test_value_pattern_match_under_an_innocent_key(self):
        ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        out = sanitize_url(f"/x?note={ghp}&q=donna")
        self.assertNotIn(ghp, out)
        self.assertIn("q=donna", out)

    def test_adapter_keeps_whole_query_redacted_and_restricts_the_exact_uri(self):
        ev = adapt("caddy.access", caddy(RAW_URI))
        self.assertEqual(ev["details"]["uri"], "/audit/api/v1/events?q=donna&tag=login&token=«redacted»")
        self.assertEqual(ev["details"]["query"], "q=donna&tag=login&token=«redacted»")
        self.assertEqual(ev["restricted"], {"uri": RAW_URI})
        self.assertNotIn(TOKEN, json.dumps(ev["details"]) + ev["summary"] + str(ev.get("target")))
        self.assertNotIn("cookie-secret", json.dumps(ev))  # Authorization / Cookie headers are never copied
        self.assertNotIn("restricted", adapt("caddy.access", caddy("/plain?q=1")))  # nothing redacted -> nothing restricted

    def test_restricted_is_kept_verbatim_only_for_caddy_and_only_uri(self):
        r = Redactor()
        core = normalize(adapt("caddy.access", caddy(RAW_URI2)), r)
        self.assertEqual(core["restricted"]["uri"], RAW_URI2)  # NOT redacted, exact
        self.assertIn("restricted-full", core["tags"])
        self.assertNotIn("code=" + CODE, json.dumps(core["details"]))
        other = normalize({"action": "x.y", "stream": "nullink.vault", "restricted": {"uri": RAW_URI}}, r)
        self.assertNotIn("restricted", other)
        junk = normalize({"action": "x.y", "stream": "caddy.access", "restricted": {"uri": "/a?" + "q" * 20000, "other": "x"}}, r)
        self.assertTrue(junk["restricted"]["truncated"] and len(junk["restricted"]["uri"]) == 8192)
        self.assertNotIn("other", junk["restricted"])


class FullEntryTests(ApiBase):
    def setUp(self):
        super().setUp()
        self.readers.set_allowed("morc", True, "john")
        self.readers.set_allowed("forge", True, "john")
        self.api.reader_tokens[hashlib.sha256(FORGE_TOKEN.encode()).hexdigest()] = "forge"
        self.clock = [time.time()]
        self.api.full_access = FullAccessRegistry(None, clock=lambda: self.clock[0])
        for uri, ts in ((RAW_URI, 1796867000.5), (RAW_URI2, 1796867001.5)):
            self.a.submit(adapt("caddy.access", caddy(uri, ts)))
        self.a.ship_once()
        items = self.req("/api/v1/events?source=caddy.access")[1]["items"]
        self.assertEqual(len(items), 2)
        self.e1 = [i["event_id"] for i in items if "token" in json.dumps(i["sections"]["details"]["query"])][0]
        self.e2 = [i["event_id"] for i in items if i["event_id"] != self.e1][0]

    def bot(self, path, method="GET", body=None, token=BOT_TOKEN):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Authorization": "Bearer " + token}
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

    def events(self, prefix):
        return self.env.store.query({"action_prefix": prefix, "include_reads": True}, limit=100)["items"]

    # ---- John sees the exact text; everyone else the redacted copy ----
    def test_john_sees_the_exact_stored_query_bots_see_it_redacted(self):
        st, full = self.req(f"/api/v1/events/{self.e2}")
        self.assertEqual(st, 200)
        self.assertEqual(full["sections"]["restricted"]["uri"], RAW_URI2)
        self.assertIn(SQLI, json.dumps(full["sections"]["restricted"]))
        self.assertEqual(full["sections"]["restricted"]["query_params"][1]["value"], SQLI)  # decoded view of the attack
        self.assertIn(RAW_URI2, full["sections"]["raw"])
        st, pub = self.req(f"/api/v1/events/{self.e2}?full=0")  # John can also ask for the public copy
        self.assertNotIn("restricted", pub["sections"])
        # a bot: public copy only, even though it has read access
        st, b = self.bot(f"/api/v1/events/{self.e2}")
        self.assertEqual(st, 200)
        text = json.dumps(b)
        for secret in (CODE, SQLI, "DROP TABLE"):
            self.assertNotIn(secret, text)
        self.assertNotIn("restricted", b["sections"])
        self.assertTrue(b["has_full_entry"])
        self.assertIn("full query restricted", json.dumps(b["sections"]["flags"]))
        self.assertIn("code=«redacted»", b["sections"]["details"]["query"])
        self.assertIn("UNION%20SELECT%20user,pass%20FROM%20users--", b["sections"]["details"]["query"])  # non-secret values kept
        self.assertEqual(b["sections"]["integrity"]["status"], "ok")  # integrity is still checked on the real text

    def test_full_param_without_a_grant_is_refused_for_bots(self):
        st, body = self.bot(f"/api/v1/events/{self.e1}?full=1")
        self.assertEqual((st, body["error"], body["request_status"]), (403, "full_access_required", "none"))
        self.assertNotIn(TOKEN, json.dumps(body))
        self.assertTrue(self.events("audit.access.denied"))

    def test_intact_text_is_nowhere_a_bot_or_a_list_can_reach(self):
        sweep = []
        for path in ("/api/v1/events", "/api/v1/events?view=rows", "/api/v1/events?full=0", f"/api/v1/events/{self.e1}",
                     f"/api/v1/events/{self.e1}?full=0", "/api/v1/actors/web-client/events", "/api/v1/tags", "/api/v1/servers",
                     "/api/v1/integrity", "/api/v1/export", "/api/v1/export?format=csv", "/api/v1/export?full=0",
                     "/api/v1/days/2026-12-09", "/api/v1/events?tag=restricted-full"):
            for who in ("bot", "john-list"):
                if who == "bot":
                    st, body = self.bot(path)
                elif path.startswith("/api/v1/events/"):
                    continue  # John's single-entry view is the one place the text appears (tested above)
                else:
                    st, body = self.req(path)
                sweep.append((path, who, st, body if isinstance(body, bytes) else json.dumps(body).encode()))
        self.assertTrue(any(st == 200 for _, _, st, _ in sweep))
        for path, who, st, body in sweep:
            for secret in (TOKEN.encode(), CODE.encode(), SQLI.encode(), b"DROP TABLE", b"cookie-secret"):
                self.assertNotIn(secret, body, f"{who} {path}")
        # John's tag chip exists so he can find them, and bots can see that tag too (it holds no secret)
        st, js = self.req("/api/v1/events?tag=restricted-full")
        self.assertEqual(len(js["items"]), 2)

    def test_bot_search_cannot_reach_into_redacted_values(self):
        for q in (TOKEN, CODE, "T0pS3cretTokenValue99", "DROP", "token T0pS3cretTokenValue99"):
            st, js = self.bot("/api/v1/events?q=" + __import__("urllib.parse").parse.quote(q))
            self.assertEqual((st, js["items"]), (200, []), q)
        st, js = self.bot("/api/v1/events?q=donna")  # the kept (non-secret) value is still searchable
        self.assertTrue(any(i["event_id"] == self.e1 for i in js["items"]))
        # John's list search doesn't index the intact block either
        self.assertEqual(self.req("/api/v1/events?q=" + TOKEN)[1]["items"], [])

    def test_sse_stream_never_carries_the_text(self):
        head = self.env.store.central_head()[0]
        s = self._sse(f"/api/v1/stream?since={head - 3}")
        time.sleep(0.2)
        self.a.submit(adapt("caddy.access", caddy(RAW_URI, 1796867100.5)))
        self.a.ship_once()
        _, buf = self._read_ids(s, 1)
        s.close()
        self.assertIn(b"web request", buf)
        for secret in (TOKEN.encode(), b"restricted"):
            self.assertNotIn(secret, buf)

    # ---- request / approve / deny / expire ----
    def test_request_pending_deny_then_new_request_then_approve_then_view(self):
        st, js = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {"reason": "checking a possible token leak"})
        self.assertEqual((st, js["request"]["status"]), (200, "pending"))
        rid = js["request"]["id"]
        # asking again while pending returns the same request, no second event
        self.assertEqual(self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {})[1]["request"]["id"], rid)
        self.assertEqual(len(self.events("audit.full.request")), 1)
        st, body = self.bot(f"/api/v1/events/{self.e1}?full=1")  # pending reveals nothing
        self.assertEqual((st, body["request_status"]), (403, "pending"))
        # John sees it and denies it
        self.assertEqual(self.req("/api/v1/full-access")[1]["requests"][0]["id"], rid)
        st, js = self.req(f"/api/v1/admin/full-access/{rid}/deny", "POST", body={})
        self.assertEqual((st, js["request"]["status"]), (200, "denied"))
        st, body = self.bot(f"/api/v1/events/{self.e1}?full=1")  # denied reveals nothing
        self.assertEqual((st, body["request_status"]), (403, "denied"))
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", body={})[0], 409)  # decided already
        # a fresh request, approved this time
        rid2 = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {"reason": "second try"})[1]["request"]["id"]
        self.assertNotEqual(rid, rid2)
        st, js = self.req(f"/api/v1/admin/full-access/{rid2}/approve", "POST", body={})
        self.assertEqual(js["request"]["status"], "approved")
        self.assertEqual(js["request"]["minutes"], 60)  # default: one hour
        st, full = self.bot(f"/api/v1/events/{self.e1}?full=1")
        self.assertEqual(st, 200)
        self.assertEqual(full["sections"]["restricted"]["uri"], RAW_URI)
        # the grant covers that ONE entry only
        st, body = self.bot(f"/api/v1/events/{self.e2}?full=1")
        self.assertEqual((st, body["error"]), (403, "full_access_required"))
        # ...and only that bot
        st, body = self.bot(f"/api/v1/events/{self.e1}?full=1", token=FORGE_TOKEN)
        self.assertEqual(st, 403)
        # lists/export stay public even for the approved bot
        self.assertNotIn(TOKEN.encode(), json.dumps(self.bot("/api/v1/events")[1]).encode())
        self.assertEqual(self.bot("/api/v1/export?full=1")[0], 403)

    def test_grant_expires_and_expiry_is_audited_once(self):
        rid = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {"reason": "x"})[1]["request"]["id"]
        self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", body={"minutes": 15})
        self.assertEqual(self.bot(f"/api/v1/events/{self.e1}?full=1")[0], 200)
        self.clock[0] += 14 * 60
        self.assertEqual(self.bot(f"/api/v1/events/{self.e1}?full=1")[0], 200)
        self.clock[0] += 2 * 60  # past 15 minutes
        st, body = self.bot(f"/api/v1/events/{self.e1}?full=1")
        self.assertEqual((st, body["request_status"]), (403, "expired"))
        self.api.sweep(force=True)
        self.api.sweep(force=True)
        ex = self.events("audit.full.expire")
        self.assertEqual(len(ex), 1)
        self.assertEqual(self.req("/api/v1/full-access")[1]["requests"][0]["status"], "expired")
        # an unanswered request expires after 7 days and is audited too
        rid2 = self.bot(f"/api/v1/events/{self.e2}/full-access", "POST", {})[1]["request"]["id"]
        self.clock[0] += 8 * 86400
        self.assertEqual(self.bot(f"/api/v1/events/{self.e2}?full=1")[1]["request_status"], "expired")
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid2}/approve", "POST", body={})[0], 409)  # cannot approve an expired request
        self.api.sweep(force=True)
        self.assertEqual(len(self.events("audit.full.expire")), 2)

    def test_only_john_can_approve_or_deny(self):
        rid = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {"reason": "please"})[1]["request"]["id"]
        # the requesting bot, another allowed bot, and a gate-forged editor header cannot decide
        for tok in (BOT_TOKEN, FORGE_TOKEN):
            for act in ("approve", "deny"):
                st, body = self.bot(f"/api/v1/admin/full-access/{rid}/{act}", "POST", {"minutes": 1440}, token=tok)
                self.assertEqual((st, body["error"]), (403, "admin_only"))
        ed = {"X-Nullaudit-Gate": GATE, "X-Nullaudit-User": "morc", "X-Nullaudit-Kind": "editor"}
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", who=None, headers=ed, body={})[0], 403)
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", who="badgate", body={})[0], 401)
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", who=None, body={})[0], 401)
        self.assertEqual(self.api.full_access.get(rid)["status"], "pending")
        self.assertEqual(self.bot(f"/api/v1/events/{self.e1}?full=1")[0], 403)
        # a bot not ticked on the user-management screen cannot even ask
        self.readers.set_allowed("forge", False, "john")
        st, body = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {}, token=FORGE_TOKEN)
        self.assertEqual((st, body["error"]), (403, "bot_not_allowed"))
        # John cannot "request" (he already sees everything); entries without a full copy cannot be requested
        self.assertEqual(self.req(f"/api/v1/events/{self.e1}/full-access", "POST", body={})[0], 400)
        plain = self.req("/api/v1/events?action=vault.delete")[1]["items"][0]["event_id"]
        self.assertEqual(self.bot(f"/api/v1/events/{plain}/full-access", "POST", {})[0], 404)

    def test_every_step_is_an_audit_event_without_the_secret(self):
        self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {"reason": f"please show it, token={TOKEN} was in the URL"})
        rid = self.api.full_access.listing()[0]["id"]
        self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", body={"minutes": 30})
        self.bot(f"/api/v1/events/{self.e1}?full=1")          # approved bot view
        self.req(f"/api/v1/events/{self.e1}")                 # John's view
        self.req("/api/v1/export?full=1")                     # John's full export
        rid2 = self.bot(f"/api/v1/events/{self.e2}/full-access", "POST", {})[1]["request"]["id"]
        self.req(f"/api/v1/admin/full-access/{rid2}/deny", "POST", body={})
        self.clock[0] += 3600
        self.api.sweep(force=True)
        for action, n in (("audit.full.request", 2), ("audit.full.approve", 1), ("audit.full.deny", 1),
                          ("audit.full.view", 2), ("audit.full.export", 1), ("audit.full.expire", 1)):
            self.assertEqual(len(self.events(action)), n, action)
        views = self.events("audit.full.view")
        self.assertEqual({v["actor_id"] for v in views}, {"john", "morc"})
        ev = self.req(f"/api/v1/events/{self.events('audit.full.approve')[0]['event_id']}?full=0")[1]
        d = ev["sections"]["details"]
        self.assertEqual((d["bot"], d["event_id"], d["decided_by"], d["minutes"]), ("morc", self.e1, "john", 30))
        self.assertEqual(ev["sections"]["who"]["actor"], "john")
        # NOTHING in the audit about all this carries the intact text (the reason a bot typed is redacted too)
        for r in self.env.store.query({"include_reads": True}, limit=200)["items"]:
            if r["stream"] == "caddy.access":
                continue
            blob = json.dumps({k: v for k, v in r.items() if not isinstance(v, bytes)}, default=str)
            self.assertNotIn(TOKEN, blob, r["action"])
            self.assertNotIn(SQLI, blob, r["action"])

    def test_fail_closed_when_the_audit_is_down(self):
        rid = self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {})[1]["request"]["id"]
        self.audit_ok = False
        self.assertEqual(self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", body={})[0], 503)
        self.assertEqual(self.api.full_access.get(rid)["status"], "pending")
        self.assertEqual(self.req(f"/api/v1/events/{self.e1}")[0], 503)  # even John's full view must be recorded
        self.assertEqual(self.req(f"/api/v1/events/{self.e1}?full=0")[0], 200)  # the public copy is fine
        self.audit_ok = True
        self.req(f"/api/v1/admin/full-access/{rid}/approve", "POST", body={})
        self.audit_ok = False
        self.assertEqual(self.bot(f"/api/v1/events/{self.e1}?full=1")[0], 503)  # approved bot view not recordable -> refused
        self.assertEqual(self.bot(f"/api/v1/events/{self.e2}/full-access", "POST", {})[0], 503)
        self.assertEqual(self.api.full_access.latest_status("morc", self.e2), "denied")  # no live unaudited request

    # ---- the text must not leak into logs, tags, checkpoints or the collector's flags ----
    def test_no_leak_to_logs_tags_checkpoints_or_secret_flags(self):
        records = []

        class H(logging.Handler):
            def emit(self, rec):
                records.append(rec.getMessage())
        h = H(level=logging.DEBUG)
        logging.getLogger().addHandler(h)
        old = logging.getLogger().level
        logging.getLogger().setLevel(logging.DEBUG)
        try:
            self.bot(f"/api/v1/events/{self.e1}/full-access", "POST", {})
            self.req(f"/api/v1/events/{self.e1}")
            self.a.submit(adapt("caddy.access", caddy(RAW_URI, 1796867200.5)))
            self.a.ship_once()
        finally:
            logging.getLogger().removeHandler(h)
            logging.getLogger().setLevel(old)
        self.assertNotIn(TOKEN, "\n".join(records))
        row = self.env.store.get_event(event_id=self.e1)
        self.assertIn("restricted-full", [t["tag"] for t in row["tags"]])
        self.assertNotIn("secret-suspected", [t["tag"] for t in row["tags"]])  # the collector scan skips the restricted block
        for t in self.env.store.tag_counts():
            self.assertNotIn(TOKEN.lower(), json.dumps(t).lower())
        # the checkpoint signs hashes only
        from nullaudit.collector.checkpoint import make_checkpoint
        from nullaudit.keys import SigningKey
        c = make_checkpoint(self.env.store, SigningKey.generate(), "k1")
        self.assertNotIn(TOKEN, json.dumps(c, default=str))

    def test_chain_still_verifies_with_restricted_entries(self):
        from nullaudit.cli import verify_store
        res = verify_store(self.env.store)
        self.assertTrue(res["ok"], res)
        # tampering with the restricted text breaks the entry hash like any other edit
        db = self.env.store.db
        row = self.env.store.get_event(event_id=self.e1)
        db.execute("DROP TRIGGER events_no_upd")
        db.execute("UPDATE events SET canonical=? WHERE event_id=?", (row["canonical"].replace(TOKEN, "X" * len(TOKEN)), self.e1))
        db.commit()
        self.assertEqual(self.req(f"/api/v1/events/{self.e1}?full=0")[1]["sections"]["integrity"]["ok"], False)


class FullAccessRegistryTests(unittest.TestCase):
    def test_persists_privately_and_fails_closed(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "x", "full-access.json")
        r = FullAccessRegistry(p)
        rec, created = r.request("morc", "e1", "why")
        r.decide(rec["id"], True, "john", 15)
        self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        self.assertIsNotNone(FullAccessRegistry(p).valid_grant("morc", "e1"))
        self.assertIsNone(FullAccessRegistry(p).valid_grant("forge", "e1"))
        open(p, "w").write("garbage")
        self.assertIsNone(FullAccessRegistry(p).valid_grant("morc", "e1"))

    def test_limits(self):
        r = FullAccessRegistry(None)
        for i in range(20):
            r.request("morc", f"e{i}", "")
        with self.assertRaises(ValueError):
            r.request("morc", "e99", "")
        rec = r.request("forge", "e1", "")[0]
        self.assertEqual(r.decide(rec["id"], True, "john", 99999)["minutes"], 1440)  # bounded
        self.assertEqual(r.decide("fr-000000000000", True, "john"), None)


if __name__ == "__main__":
    unittest.main()


class SshFingerprintTests(unittest.TestCase):
    def test_public_key_fingerprint_kept_but_random_secret_redacted(self):
        from nullaudit.redact import Redactor
        r = Redactor(hmac_key=b"k")
        fp = "SHA256:P9id77JWclBk2E1D6SLMSAbBAA2lQDN2IrwND0CjN38"
        line = f"Accepted publickey for morc from 1.2.3.4 port 5 ssh2: ED25519 {fp}"
        out, _ = r.clean_text(line)
        self.assertIn(fp, out)
        out2, _ = r.clean_text("value P9id77JWclBk2E1D6SLMSAbBAA2lQDN2IrwND0CjN38")
        self.assertNotIn("P9id77JWclBk2E1D6SLMSAbBAA2lQDN2IrwND0CjN38", out2)
