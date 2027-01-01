"""Regression tests for the high-severity review findings: file register scope, guest phone access,
flagged-phone wipe, malformed purge, and VNC connections outliving their session."""
import base64
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import server
import vnc_win
from phone_bridge import PhoneBridge
from tests import test_files_manager as _fm
from tests import test_guest as _guest
from tests import test_nullvault_stage2 as _s2
from tests import test_vnc_nullwin1 as _vnc
from tests.test_auth import AuthBase, totp_code

LOCAL = {"host": "127.0.0.1", "xff": None, "proto": None}
DEVICE = "a" * 32


class FileRegisterTests(_fm.FMBase):
    def setUp(self):
        super().setUp()
        self.note = _fm._put("docs/note.md", b"note\n")

    def register(self, path, **kw):
        return self.req("/api/files/register", "POST", {"path": str(path)}, **kw)

    def bearer(self):
        tok = server.create_api_token("agent", ["health:read"], ["morc"])[1]
        return {"Authorization": f"Bearer {tok}"}

    def test_bearer_token_refused(self):
        before = server.load_files()
        st, _, js, _ = self.register(self.note, headers=self.bearer())
        self.assertEqual((st, js.get("error")), (403, "forbidden"))
        self.assertEqual(server.load_files(), before)

    def test_owner_session_needs_stepup(self):
        self.age_stepup()
        st, _, js, _ = self.register(self.note, cookie=self.owner)
        self.assertEqual((st, js.get("error")), (403, "step_up_required"))
        self.assertEqual(self.req("/api/auth/stepup", "POST", {"code": totp_code(1)}, cookie=self.owner)[0], 200)
        self.assertEqual(self.register(self.note, cookie=self.owner)[0], 200)

    def test_sensitive_paths_refused_even_for_localhost(self):
        link = server.BASE / "docs" / "innocent.txt"
        link.unlink(missing_ok=True)
        link.symlink_to(server.SESSION_SECRET_FILE)
        (server.DATA / "tokens.json").touch()
        before = server.load_files()
        for p in (server.SESSION_SECRET_FILE, server.DATA / "tokens.json", server.FILES_FILE, link,
                  f"{server.BASE}/docs/../secrets/session_secret.txt",
                  _fm._put(".env"), _fm._put("docs/.hidden/x.txt"), _fm._put("docs/server.key"),
                  _fm._put("docs/api_token.txt"), _fm._put("deploy/other.txt"), "/etc/hostname"):
            for kw in (LOCAL, {"cookie": self.owner}):
                st, _, js, _ = self.register(p, **kw)
                self.assertEqual((str(p), st, js.get("error")), (str(p), 400, "path_not_allowed"))
        self.assertEqual(server.load_files(), before)

    def test_local_helper_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            extra = Path(tmp) / "notes.md"
            extra.write_text("x")
            with patch.object(server, "REGISTER_EXTRA_ROOTS", (Path(tmp),)):
                for p in (self.note, _fm._put("foo.txt"), extra):
                    self.assertEqual(self.register(p, **LOCAL)[0], 200, p)


class GuestPhoneTests(AuthBase):
    request = _guest.GuestTests.request
    approve = _guest.GuestTests.approve
    redeem = _guest.GuestTests.redeem
    guest = _guest.GuestTests.guest

    def setUp(self):
        super().setUp()
        server.GUEST_FILE.unlink(missing_ok=True)
        self.enable_totp()
        self.owner = self.login(totp_code())[2]

    ROUTES = (("GET", "/api/phone/devices"), ("GET", f"/api/phone/screen/frame?device_id={DEVICE}"),
              ("GET", f"/api/phone/browse?device_id={DEVICE}&root_id=x"), ("GET", "/api/phone/staged"),
              ("GET", f"/api/phone/staged/{DEVICE}/download"), ("POST", "/api/phone/pairing-code"),
              ("POST", "/api/phone/control"), ("POST", "/api/phone/stage"),
              ("DELETE", f"/api/phone/devices/{DEVICE}"))

    def test_guests_refused_on_every_browser_route(self):
        for scope in ("read", "full"):
            ck, _ = self.guest(scope)
            # A non-Bearer Authorization header skips _guest_gate, so the handlers must refuse too.
            for headers in ({}, {"Authorization": "Basic x"}):
                for method, path in self.ROUTES:
                    st, _, js, _ = self.req(path, method, {} if method == "POST" else None, cookie=ck, headers=headers)
                    self.assertEqual((path, st, js.get("error")), (path, 403, "guest_forbidden"))

    def test_owner_and_device_token_still_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = PhoneBridge(Path(tmp) / "data", Path(tmp) / "stage")
            with patch.object(server, "get_bridge", lambda *_: bridge):
                st, _, code, _ = self.req("/api/phone/pairing-code", "POST", {}, cookie=self.owner)
                self.assertEqual(st, 200)
                st, _, paired, _ = self.req("/api/phone/pair", "POST", {"code": code["code"], "name": "Pixel"})
                self.assertEqual(st, 201)
                st, _, js, _ = self.req("/api/phone/screen/status", "POST", {"active": True},
                                        headers={"Authorization": f"Bearer {paired['token']}"})
                self.assertEqual(st, 200, js)
                st, _, js, _ = self.req("/api/phone/devices", cookie=self.owner)
                self.assertEqual((st, len(js["devices"])), (200, 1))


class FlaggedStatusTests(_s2.S2Base):
    def test_flagged_phone_is_not_told_to_wipe(self):
        _, js, _, _ = self.signed_call(self.dev, "/api/vault/status/token", "status")
        status_auth = {"Authorization": "Bearer " + js["status_token"]}
        self.sync(self.dev, apk=self.apk(base_apk_sha256="ee" * 32))
        want = self.req("/api/vault/status", headers=self.bearer(self.dev))
        got = self.req("/api/vault/status", headers=status_auth)
        self.assertEqual((got[0], got[2].get("error")), (403, "flagged"))
        self.assertNotIn("wipe", got[2])
        self.assertEqual(got[2], want[2])
        self.assertEqual(self.revoke(self.dev["js"]["device_id"])[0], 200)
        st, _, js, _ = self.req("/api/vault/status", headers=status_auth)
        self.assertEqual((st, js), (403, {"error": "revoked", "wipe": True}))


class PurgeTests(_fm.FMBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.j("/api/fm/trash", {"ids": ["aaa111", "pic222"]})[2]["trashed"], 2)

    def left(self):
        return {f["id"] for f in server.load_files() if f.get("trashed_at")}

    def test_malformed_purge_deletes_nothing(self):
        for body in ({}, {"ids": "aaa111"}, {"ids": []}, {"ids": None}, {"ids": {}}, {"ids": [None]}):
            st, _, js, _ = self.j("/api/fm/purge", body)
            self.assertEqual((body, st, js.get("error")), (body, 400, "ids_required"))
        self.assertEqual(self.left(), {"aaa111", "pic222"})
        for p in ("a.txt", "pic.png"):
            self.assertTrue((server.BASE / "data/files" / p).exists())

    def test_purge_only_selected_and_empty_trash_still_empties(self):
        st, _, js, _ = self.j("/api/fm/purge", {"id": "aaa111"})
        self.assertEqual((st, js["purged"], self.left()), (200, 1, {"pic222"}))
        self.assertTrue((server.BASE / "data/files/pic.png").exists())
        self.assertEqual(self.j("/api/fm/trash", {"ids": ["htm333"]})[2]["trashed"], 1)
        self.assertEqual(self.j("/api/fm/purge", {"ids": ["pic222"]})[2]["purged"], 1)
        self.assertEqual(self.j("/api/fm/empty-trash", {})[2]["purged"], 1)
        self.assertEqual(self.left(), set())


class StreamRfb(threading.Thread):
    """RFB peer that authenticates and then, optionally, sends screen data without a pause."""

    def __init__(self, flood):
        super().__init__(daemon=True)
        self.flood = flood
        self.closed = threading.Event()
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.srv.settimeout(8)
        self.port = self.srv.getsockname()[1]

    def run(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(20)
            try:
                conn.sendall(vnc_win.RFB_VERSION)
                _vnc._recvall(conn, 12)
                conn.sendall(bytes((1, 2)))
                _vnc._recvall(conn, 1)
                conn.sendall(_vnc.CHALLENGE)
                _vnc._recvall(conn, 16)
                conn.sendall(b"\x00\x00\x00\x00")
                while self.flood:
                    conn.sendall(b"x" * 4096)
                while conn.recv(4096):
                    pass
            except TimeoutError:
                return
            except OSError:
                pass
            self.closed.set()


class VncSessionTests(AuthBase):
    open_ws = _vnc.VncHttpTests.open_ws

    def setUp(self):
        super().setUp()
        keyfile = server.DATA / "vnc-test-vault.key"
        keyfile.write_text(base64.b64encode(os.urandom(32)).decode("ascii"))
        env = patch.dict(os.environ, {"NULLINK_VAULT_KEY_FILE": str(keyfile)})
        env.start()
        self.addCleanup(env.stop)
        vnc_win.cred_path().unlink(missing_ok=True)
        self.owner = self.new_owner()

    def connect(self, cookie=None, path="/vnc/nullwin1/ws", flood=False):
        vnc_win.apply_update({"vnc_password": _vnc.PASSWORD})
        rfb = StreamRfb(flood)
        self.addCleanup(rfb.srv.close)
        rfb.start()
        with patch.object(vnc_win, "nullwin1_target", lambda: ("127.0.0.1", rfb.port)):
            sock, status, head, rest = self.open_ws(cookie=cookie or self.owner, path=path)
            self.addCleanup(sock.close)
            self.assertEqual(status, 101, head)
            ws = _vnc.ClientWS(sock, rest)
            ws.recv_exact(12)
            ws.send(0x2, b"RFB 003.008\n")
            ws.recv_exact(2)
            ws.send(0x2, b"\x01")
            self.assertEqual(ws.recv_exact(4), b"\x00\x00\x00\x00")
        return rfb, sock

    def assert_client_closed(self, sock):
        sock.settimeout(5)
        try:
            while sock.recv(65536):
                pass
        except ConnectionError:
            pass

    def new_owner(self):
        return "__Host-nullink_session=" + server.create_session("198.51.100.11", "other", "totp")[0]

    def test_logout_closes_only_that_session(self):
        other, _ = self.connect(cookie=self.new_owner(), path="/vnc/nullwin1/ws?c=other-conn-1")
        for path in ("/vnc/nullwin1/ws", "/vnc/nullwin1/ws?c=owner-conn-1"):  # with and without a connection id
            cookie = self.new_owner()
            rfb, sock = self.connect(cookie=cookie, path=path)
            self.assertEqual(self.req("/api/auth/logout", "POST", {}, cookie=cookie)[0], 200)
            self.assertTrue(rfb.closed.wait(3))
            self.assert_client_closed(sock)
        self.assertFalse(other.closed.is_set())

    def test_logout_all_closes_other_sessions(self):
        rfb, sock = self.connect(cookie=self.new_owner())
        self.assertEqual(self.req("/api/auth/logout-all", "POST", {}, cookie=self.owner)[0], 200)
        self.assertTrue(rfb.closed.wait(3))
        self.assert_client_closed(sock)

    def test_expiry_closes_a_busy_connection_with_a_stalled_browser(self):
        with patch.object(vnc_win, "SESSION_CHECK_SEC", 0.1):
            rfb, sock = self.connect(flood=True)  # the browser never reads, so the relay blocks in send
            before = server.load_sessions()
            self.assertFalse(rfb.closed.wait(0.6), "a valid session must stay connected")
            self.assertEqual(server.load_sessions(), before, "polling must not touch the session")
            for rec in before.values():
                rec["expires_at"] = time.time() - 1
            server.save_sessions(before)
            self.assertTrue(rfb.closed.wait(3))
            self.assert_client_closed(sock)

    def test_session_check_failure_closes(self):
        with patch.object(vnc_win, "SESSION_CHECK_SEC", 0.1):
            rfb, _ = self.connect(flood=True)
            with patch.object(server, "owner_session_live", side_effect=RuntimeError("store")):
                self.assertTrue(rfb.closed.wait(3))

    def test_revoke_during_handshake_never_connects(self):
        real = vnc_win.upstream_vnc_auth

        def revoke_then_auth(*a):
            real(*a)
            server.revoke_all_sessions()
        with patch.object(vnc_win, "upstream_vnc_auth", revoke_then_auth), self.assertRaises(ConnectionError):
            self.connect()
        self.assertEqual(vnc_win._open, set())
