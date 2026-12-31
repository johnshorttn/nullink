"""A guest cookie plus an Authorization header must never get past the guest gate."""
import unittest
from unittest.mock import patch

import server
from tests.test_auth import TOTP_SECRET, AuthBase, totp_code

# Headers that do not resolve to a live Bearer token.
BAD_AUTH = ("Basic x", "Basic dXNlcjpwYXNz", "Digest a=b", "x", "", "Bearer", "Bearer ",
            "Bearer nlk_invalid", "Bearer nvd_invalid")
NON_BEARER = ("Basic x", "Digest a=b", "x", "", "Bearer")


class GuestGateBypassTests(AuthBase):
    def setUp(self):
        super().setUp()
        for f in (server.GUEST_FILE, server.GUEST_AUDIT_FILE, server.TOKENS_FILE, server.FILES_FILE):
            f.unlink(missing_ok=True)
        self.enable_totp()
        st, _, self.owner = self.login(totp_code())
        self.assertEqual(st, 200)

    def guest(self, scope="read"):
        value, _ = server.create_guest_session(
            {"id": "GR-AAAAAA", "name": "Guest", "scope": scope, "session_minutes": 10}, "203.0.113.5", "test")
        return f"{server.COOKIE_NAME}={value}"

    def token(self, scopes=("sessions:read", "messages:read")):
        st, _, js, _ = self.req("/api/auth/tokens", "POST",
                                {"name": "agent", "scopes": list(scopes), "sessions": ["morc"]}, cookie=self.owner)
        self.assertIn(st, (200, 201))
        return js["token"]

    def assertGuestRefused(self, res, ctx):
        self.assertEqual(res[0], 403, ctx)
        self.assertIn(res[2].get("error"), ("guest_forbidden", "guest_history_hidden"), ctx)

    def test_bad_authorization_does_not_bypass_gate(self):
        routes = [("GET", "/api/auth/sessions"), ("GET", "/api/auth/tokens"), ("GET", "/api/auth/gate"),
                  ("GET", "/api/files"), ("GET", "/api/files/abc/download"), ("GET", "/api/tasks"),
                  ("POST", "/api/files/register"), ("POST", "/api/auth/logout-all"), ("POST", "/api/labels"),
                  ("PUT", "/api/files/save"), ("PATCH", "/api/labels/x"), ("DELETE", "/api/labels/x")]
        ck = self.guest()
        with patch.object(server, "guacamole_desktop_launch", return_value={"ok": True}) as launch:
            for value in BAD_AUTH:
                for method, path in routes + [("GET", "/api/desktop/launch")]:
                    res = self.req(path, method, {} if method != "GET" else None, cookie=ck,
                                   headers={"Authorization": value})
                    self.assertGuestRefused(res, (value, method, path))
            launch.assert_not_called()

    def test_totp_secret_exfiltration_chain_blocked(self):
        for scope in ("read", "full"):
            for value in BAD_AUTH:
                res = self.req("/api/files/register", "POST", {"path": str(server.TOTP_FILE)},
                               cookie=self.guest(scope), headers={"Authorization": value})
                self.assertGuestRefused(res, (scope, value))
                self.assertNotIn(TOTP_SECRET.encode(), res[3])
        self.assertEqual(server.load_files(), [])

    def test_resolve_auth_rejects_non_bearer_even_for_owner(self):
        for value in NON_BEARER:
            self.assertEqual(self.req("/api/labels", cookie=self.owner, headers={"Authorization": value})[0],
                             401, value)

    def test_valid_bearer_with_guest_cookie_gains_no_cookie_access(self):
        h = {"Authorization": "Bearer " + self.token()}
        ck = self.guest()
        self.assertEqual(self.req("/api/auth/gate", cookie=ck, headers=h)[0], 401)
        self.assertEqual(self.req("/api/auth/sessions", cookie=ck, headers=h)[0], 403)
        # The token's own access is unaffected by the cookie.
        self.assertEqual(self.req("/api/messages?session=morc", cookie=ck, headers=h)[0], 200)

    def test_require_auth_denies_guests_by_default(self):
        """Second layer: holds even with the gate disabled."""
        with patch.object(server.Handler, "_guest_gate", return_value=False):
            for scope in ("read", "full"):
                ck = self.guest(scope)
                for method, path in [("GET", "/api/auth/sessions"), ("GET", "/api/desktop/launch"),
                                     ("GET", "/api/auth/gate"), ("GET", "/api/files"),
                                     ("GET", "/api/phone/devices"), ("GET", "/api/phone/screen/frame"),
                                     ("POST", "/api/phone/pairing-code"), ("GET", "/api/apps/proxy/x/"),
                                     ("POST", "/api/files/register")]:
                    st = self.req(path, method, {} if method != "GET" else None, cookie=ck)[0]
                    self.assertIn(st, (401, 403), (scope, method, path))
            self.assertGuestRefused(self.req("/api/labels", "POST", {"name": "x"}, cookie=self.guest()), "read write")

    def test_register_refused_even_when_history_is_visible(self):
        with patch.object(server, "GUEST_HIDE_HISTORY", False):
            ck = self.guest("full")
            self.assertEqual(self.req("/api/files", cookie=ck)[0], 200)
            self.assertGuestRefused(self.req("/api/files/register", "POST", {"path": str(server.TOTP_FILE)},
                                             cookie=ck), "register")

    def test_legitimate_access_still_works(self):
        guest = self.guest()
        for path in ("/", "/api/me", "/api/sessions", "/api/labels", "/api/presence", "/api/apps"):
            self.assertEqual(self.req(path, cookie=guest)[0], 200, path)
        self.assertEqual(self.req("/api/labels", "POST", {"name": "from full guest"},
                                  cookie=self.guest("full"))[0], 200)

        for path in ("/api/auth/sessions", "/api/files", "/api/labels", "/api/phone/devices"):
            self.assertEqual(self.req(path, cookie=self.owner)[0], 200, path)
        self.assertEqual(self.req("/api/auth/gate", cookie=self.owner)[0], 204)

        h = {"Authorization": "Bearer " + self.token()}
        for path in ("/api/me", "/api/sessions", "/api/messages?session=morc"):
            self.assertEqual(self.req(path, headers=h)[0], 200, path)
        self.assertEqual(self.req("/api/files", headers=h)[0], 403)


if __name__ == "__main__":
    unittest.main()
