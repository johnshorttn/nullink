"""Regression tests for the medium-severity auth findings in server.py."""
import json
import os
import socket
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import server
from tests.test_auth import HTTPS_HOST, AuthBase


class SetOtpPeerTests(AuthBase):
    LOCAL = {"host": "127.0.0.1", "xff": None, "proto": None}

    def test_peer_uid_is_read_from_the_kernel(self):
        seen = []
        real = server.local_peer_uid
        with patch.object(server, "local_peer_uid", lambda h: seen.append(real(h)) or seen[-1]):
            self.assertEqual(self.req("/api/admin/set-otp", "POST", {"pin": "616161"}, **self.LOCAL)[0], 200)
        self.assertEqual(seen, [os.getuid()])

    def test_other_or_unknown_users_are_refused(self):
        for uid in (os.geteuid() + 1, 65534, None):
            with patch.object(server, "local_peer_uid", return_value=uid):
                st, _, js, _ = self.req("/api/admin/set-otp", "POST", {"pin": "616161"}, **self.LOCAL)
            self.assertEqual((st, js.get("error")), (403, "forbidden"), uid)
        self.assertFalse(server.OTP_FILE.exists())

    def test_closed_peer_socket_is_not_taken_for_root(self):
        listener = socket.create_server(("127.0.0.1", 0))
        client = socket.create_connection(listener.getsockname())
        conn, peer = listener.accept()
        handler = SimpleNamespace(client_address=peer, connection=conn)
        try:
            self.assertEqual(server.local_peer_uid(handler), os.getuid())
            client.close()
            self.assertIsNone(server.local_peer_uid(handler))
        finally:
            conn.close()
            listener.close()


class LockoutScopeTests(AuthBase):
    def fill_global(self):
        for i in range(server.GLOBAL_MAX_FAILS // server.IP_MAX_FAILS):
            for _ in range(server.IP_MAX_FAILS):
                self.login("000003", xff=f"198.18.{i}.1")

    def test_ipv6_clients_share_one_bucket_per_64(self):
        server.write_otp("494949")
        for i in range(server.IP_MAX_FAILS):
            st = self.login("000000", xff=f"2001:db8:1:2::{i + 1}")[0]
        self.assertEqual(st, 429)
        self.assertEqual(self.login("494949", xff="2001:db8:1:2:ffff::9")[0], 429)
        self.assertEqual(list(server.load_rate()["ips"]), ["2001:db8:1:2::/64"])
        self.assertEqual(self.login("494949", xff="2001:db8:1:3::1")[0], 200)
        self.assertEqual(server.rate_key("::ffff:192.0.2.1"), "192.0.2.1")

    def test_recent_login_is_exempt_from_global_lock_only(self):
        owner = "192.0.2.10"
        server.write_otp("121212")
        self.assertEqual(self.login("121212", xff=owner)[0], 200)
        server.write_otp("343434")  # keeps the record of the earlier login
        self.fill_global()
        self.assertEqual(self.login("343434", xff="192.0.2.99")[1]["scope"], "global")
        self.assertEqual(self.login("343434", xff=owner)[0], 200)
        rate = server.load_rate()
        for _ in range(server.IP_MAX_FAILS):
            server.rate_record_failure(rate, owner, time.time())
        self.assertEqual(server.rate_locked(rate, owner, time.time())[::2], (True, "client"))

    def test_exemption_expires(self):
        rate = server.load_rate()
        now = time.time()
        rate["known"]["192.0.2.10"] = now - server.KNOWN_CLIENT_TTL_SEC - 1
        rate["global"]["locked_until"] = now + 60
        self.assertTrue(server.rate_locked(rate, "192.0.2.10", now)[0])

    def test_guest_pin_failures_do_not_lock_owner_login(self):
        server.write_otp("787878")
        for i in range(server.GLOBAL_MAX_FAILS // server.IP_MAX_FAILS):
            for _ in range(server.IP_MAX_FAILS):
                self.req("/api/auth/guest/redeem", "POST", {"pin": "AAAAA-AAAAA"}, xff=f"198.18.{i}.1")
        st, _, js, _ = self.req("/api/auth/guest/redeem", "POST", {"pin": "AAAAA-AAAAA"}, xff="192.0.2.99")
        self.assertEqual((st, js["scope"]), (429, "global"))
        self.assertEqual(self.login("787878", xff="198.18.0.1")[0], 200)


class TempBase(AuthBase):
    """File routes store paths relative to BASE, so BASE must be the temp root too."""

    def setUp(self):
        super().setUp()
        p = patch.object(server, "BASE", self.root)
        p.start()
        self.addCleanup(p.stop)
        server.SCRATCH.mkdir(parents=True, exist_ok=True)


class JsonBodyTests(TempBase):
    PUBLIC = ("/api/auth/verify", "/api/guest/request", "/api/auth/guest/redeem", "/api/phone/pair")

    def raw(self, path, length, body=b"", method="POST", cookie=None):
        with socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=10) as s:
            extra = f"Cookie: {cookie}\r\n" if cookie else ""
            s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {HTTPS_HOST}\r\nX-Forwarded-For: 192.0.2.1\r\n"
                      f"X-Forwarded-Proto: https\r\n{extra}Content-Length: {length}\r\n\r\n".encode() + body)
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        return int(data.split(b" ", 2)[1]), json.loads(data.split(b"\r\n\r\n", 1)[1])

    def test_public_routes_reject_bad_bodies(self):
        for path in self.PUBLIC:
            self.assertEqual(self.raw(path, server.MAX_JSON_BYTES + 1), (413, {"error": "too_large"}))
            for length in ("abc", "-1"):
                self.assertEqual(self.raw(path, length), (400, {"error": "invalid_content_length"}))
            for body in (b"[]", b'"x"', b"null", b"1"):
                self.assertEqual(self.raw(path, len(body), body), (400, {"error": "json_object_required"}))

    def test_stalled_body_is_dropped(self):
        with patch.object(server.Handler, "timeout", 0.3):
            with socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=5) as s:
                s.sendall(f"POST /api/auth/verify HTTP/1.1\r\nHost: {HTTPS_HOST}\r\nContent-Length: 50\r\n\r\n{{".encode())
                self.assertEqual(s.recv(100), b"")
        self.assertEqual(server.Handler.timeout, 60)

    def test_large_file_save_still_works(self):
        server.write_otp("121212")
        cookie = self.login("121212")[2]
        content = "line\n" * (600 * 1024)  # ~3 MB, more once escaped
        for path in ("/api/files/save", "/api/files/preview"):
            st, _, js, _ = self.req(path, "POST", {"name": "big.txt", "content": content}, cookie=cookie)
            self.assertEqual(st, 200, (path, js))
        st, _ = self.raw("/api/labels", server.MAX_JSON_BYTES + 1, cookie=cookie)
        self.assertEqual(st, 413)


class TokenStoreTests(AuthBase):
    def setUp(self):
        super().setUp()
        server.TOKENS_FILE.unlink(missing_ok=True)

    def use(self, token):
        return self.req("/api/me", headers={"Authorization": "Bearer " + token})[0]

    def test_last_used_is_throttled(self):
        rec, token = server.create_api_token("bot", ["health:read"], ["morc"])
        with patch.object(server, "_atomic_write_json", wraps=server._atomic_write_json) as write:
            self.assertEqual([self.use(token) for _ in range(3)], [200] * 3)
            self.assertEqual(sum(c.args[0] == server.TOKENS_FILE for c in write.call_args_list), 1)
        tokens = server.load_tokens()
        tokens[0]["last_used_at"] -= server.SESSION_TOUCH_SEC + 1
        old = tokens[0]["last_used_at"]
        server.save_tokens(tokens)
        self.use(token)
        self.assertGreater(server.load_tokens()[0]["last_used_at"], old)
        self.assertEqual(server.TOKENS_FILE.stat().st_mode & 0o777, 0o600)

    def test_failed_write_keeps_the_old_store(self):
        rec, token = server.create_api_token("bot", ["health:read"], ["morc"])
        with patch.object(server.json, "dump", side_effect=OSError("disk full")):
            self.assertEqual(self.use(token), 200)
            with self.assertRaises(OSError):
                server.revoke_api_token(rec["id"])
        self.assertEqual([t["id"] for t in server.load_tokens()], [rec["id"]])

    def test_create_refuses_a_damaged_store(self):
        server.write_otp("121212")
        cookie = self.login("121212")[2]
        for damaged in ('{"tokens": [{"id": "a"', "", '{"tokens": 1}'):
            server.TOKENS_FILE.write_text(damaged)
            st, _, js, _ = self.req("/api/auth/tokens", "POST", {"name": "n", "sessions": ["morc"]}, cookie=cookie)
            self.assertEqual((st, js["error"]), (503, "token_store_unreadable"))
            self.assertEqual(server.TOKENS_FILE.read_text(), damaged)


class InboxPendingTests(TempBase):
    FILES = ("PENDING_NOTIFY", "PENDING_ASK", "PENDING_UPLOAD", "INBOX_DISMISSED")

    def setUp(self):
        super().setUp()
        for name in self.FILES:
            getattr(server, name).unlink(missing_ok=True)

    def pending(self):
        return [i for i in server.build_inbox_items() if i["kind"].startswith("pending.")]

    def test_later_uploads_appear_after_dismiss_and_handled(self):
        for act in (server.inbox_dismiss, server.inbox_mark_handled, server.inbox_dismiss):
            server.write_pending("upload", {"name": "a.txt"})
            items = self.pending()
            self.assertEqual([i["kind"] for i in items], ["pending.upload"])
            act(items[0]["id"])
            self.assertEqual(self.pending(), [], "neither the item nor its notify mirror comes back")

    def test_handling_an_old_item_keeps_the_newer_event(self):
        server.write_pending("upload", {"name": "old.txt"})
        old = self.pending()[0]["id"]
        server.write_pending("upload", {"name": "new.txt"})
        self.assertEqual(server.inbox_mark_handled(old)["cleared"], [])
        self.assertEqual([i["title"] for i in self.pending()], ["new.txt"])

    def test_event_without_timestamp_gets_a_stable_id(self):
        server.PENDING_ASK.write_text('{"message": "hi"}')
        first = self.pending()[0]["id"]
        self.assertEqual(self.pending()[0]["id"], first)
        self.assertEqual(server.inbox_mark_handled(first)["cleared"], ["pending.ask"])

    def test_ask_shows_once(self):
        server.write_otp("121212")
        cookie = self.login("121212")[2]
        for _ in range(2):
            st, *_ = self.req("/api/files/ask-morc", "POST", {"content": "x", "message": "look"}, cookie=cookie)
            self.assertEqual(st, 200)
            items = self.pending()
            self.assertEqual([i["kind"] for i in items], ["pending.ask"])
            server.inbox_mark_handled(items[0]["id"])
            self.assertEqual(self.pending(), [])

    def test_dismissed_list_keeps_the_newest(self):
        for i in range(205):
            server.inbox_dismiss(f"task:{i}")
        self.assertEqual(server.load_inbox_dismissed(), [f"task:{i}" for i in range(5, 205)])


if __name__ == "__main__":
    unittest.main()
