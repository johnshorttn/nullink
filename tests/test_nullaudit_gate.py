"""Nullink gate for the audit API: off by default (404), owner session -> john/admin,
Bearer with audit:read -> bot/editor and GET only, guests and unscoped tokens refused."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import server
from tests.test_auth import AuthBase, totp_code

SEEN = []


class FakeApi(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self):
        SEEN.append({"path": self.path, "method": self.command, **{k: v for k, v in self.headers.items()
                                                                     if k.startswith("X-Nullaudit")}})
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = _reply


class _GateFixture(AuthBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), FakeApi)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.secret_file = cls.root / "gate.secret"
        cls.secret_file.write_text("gate-secret-test")

    @classmethod
    def tearDownClass(cls):
        cls.up.shutdown()
        cls.up.server_close()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        SEEN.clear()
        self.enable_totp()

    def _on(self):
        return patch.dict(os.environ, {"NULLAUDIT_UPSTREAM": f"http://127.0.0.1:{self.up.server_address[1]}",
                                       "NULLAUDIT_GATE_SECRET_FILE": str(self.secret_file)})


class NullauditGateTests(_GateFixture):
    def test_off_by_default(self):
        st, _, cookie = self.login(totp_code())
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NULLAUDIT_UPSTREAM", None)
            st, _, js, _ = self.req("/audit/api/v1/events", cookie=cookie)
        self.assertEqual(st, 404)
        self.assertEqual(SEEN, [])

    def test_owner_session_is_john_admin(self):
        st, _, cookie = self.login(totp_code())
        with self._on():
            self.assertEqual(self.req("/audit/api/v1/events")[0], 401)
            st, _, js, _ = self.req("/audit/api/v1/events?q=x", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(SEEN[-1]["X-Nullaudit-User"], "john")
        self.assertEqual(SEEN[-1]["X-Nullaudit-Kind"], "admin")
        self.assertEqual(SEEN[-1]["X-Nullaudit-Gate"], "gate-secret-test")
        self.assertEqual(SEEN[-1]["path"], "/api/v1/events?q=x")

    def test_bot_bearer_read_only(self):
        rec = {"id": "tok9", "name": "Morc", "scopes": ["audit:read"], "sessions": []}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: rec if t == "bot-token" else None):
            st, _, js, _ = self.req("/audit/api/v1/events", headers={"Authorization": "Bearer bot-token"})
            self.assertEqual(st, 200)
            self.assertEqual((SEEN[-1]["X-Nullaudit-User"], SEEN[-1]["X-Nullaudit-Kind"]), ("morc", "editor"))
            n = len(SEEN)
            st, *_ = self.req("/audit/api/v1/events/00000000-0000-7000-8000-000000000000/tags", "POST",
                              body={"tag": "x"}, headers={"Authorization": "Bearer bot-token"})
            self.assertEqual(st, 403)
            self.assertEqual(len(SEEN), n)
        rec2 = {"id": "tok8", "name": "Jinx", "scopes": ["files:read"], "sessions": []}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: rec2):
            st, _, js, _ = self.req("/audit/api/v1/events", headers={"Authorization": "Bearer other"})
        self.assertEqual(st, 403)
        self.assertEqual(js.get("missing_scopes"), ["audit:read"])

    def test_owner_post_needs_trusted_origin(self):
        st, _, cookie = self.login(totp_code())
        with self._on():
            st, *_ = self.req("/audit/api/v1/events/00000000-0000-7000-8000-000000000000/tags", "POST",
                              body={"tag": "x"}, cookie=cookie, headers={"Origin": "https://evil.example"})
            self.assertEqual(st, 403)
            st, *_ = self.req("/audit/api/v1/events/00000000-0000-7000-8000-000000000000/tags", "POST",
                              body={"tag": "x"}, cookie=cookie, headers={"Origin": server.SSH_ALLOWED_ORIGINS[1]})
        self.assertEqual(st, 200)
        self.assertEqual(SEEN[-1]["method"], "POST")


class NullauditGateFullAccessTests(_GateFixture):
    """A bot may POST exactly one thing through the gate: a request for one full entry."""
    EID = "00000000-0000-7000-8000-000000000000"

    def test_bot_can_only_post_a_full_entry_request(self):
        rec = {"id": "tok9", "name": "Morc", "scopes": ["audit:read"], "sessions": []}
        h = {"Authorization": "Bearer bot-token"}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: rec if t == "bot-token" else None):
            st, *_ = self.req(f"/audit/api/v1/events/{self.EID}/full-access", "POST", body={"reason": "SQLi check"}, headers=h)
            self.assertEqual(st, 200)
            self.assertEqual((SEEN[-1]["method"], SEEN[-1]["X-Nullaudit-Kind"], SEEN[-1]["X-Nullaudit-User"]),
                             ("POST", "editor", "morc"))
            n = len(SEEN)
            for path in ("/audit/api/v1/admin/full-access/fr-aaaaaaaaaaaa/approve", "/audit/api/v1/admin/readers",
                         f"/audit/api/v1/events/{self.EID}/tags", f"/audit/api/v1/events/{self.EID}/full-access/x"):
                self.assertEqual(self.req(path, "POST", body={"allowed": True, "bot": "morc"}, headers=h)[0], 403, path)
            self.assertEqual(len(SEEN), n)  # none of those reached the audit API

    def test_owner_can_approve_through_the_gate_with_origin(self):
        st, _, cookie = self.login(totp_code())
        with self._on():
            st, *_ = self.req("/audit/api/v1/admin/full-access/fr-aaaaaaaaaaaa/approve", "POST", body={"minutes": 60},
                              cookie=cookie, headers={"Origin": "https://evil.example"})
            self.assertEqual(st, 403)
            st, *_ = self.req("/audit/api/v1/admin/full-access/fr-aaaaaaaaaaaa/approve", "POST", body={"minutes": 60},
                              cookie=cookie, headers={"Origin": server.SSH_ALLOWED_ORIGINS[1]})
        self.assertEqual(st, 200)
        self.assertEqual((SEEN[-1]["X-Nullaudit-User"], SEEN[-1]["X-Nullaudit-Kind"]), ("john", "admin"))
