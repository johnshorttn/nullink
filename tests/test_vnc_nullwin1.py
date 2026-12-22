"""nullwin1 noVNC: encrypted password, step-up, and the RFB WebSocket proxy.

The proxy must pick security type 2 from UltraVNC's list (17, 117, 2) and
answer the DES challenge itself. The browser is only offered type None.
"""
import base64
import os
import socket
import stat
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import server
import vnc_win
from tests.test_auth import AuthBase, HTTPS_HOST, totp_code

ORIGIN = "https://nullink.216.158.238.236.sslip.io"
PASSWORD = "s3cret"
CHALLENGE = bytes(range(16))
# Independent DES-ECB vector: bit-reversed key of b"s3cret\\x00\\x00", challenge 00..0f.
DES_RESPONSE = bytes.fromhex("fc9a2bb8546a63388eb45b530d3a6337")


def _recvall(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return bytes(buf)


class MockRfb(threading.Thread):
    """Tiny RFB 003.008 server. Offers the given security types, then echoes a marker."""

    def __init__(self, types=(17, 117, 2)):
        super().__init__(daemon=True)
        self.types = tuple(types)
        self.selected = None
        self.response = None
        self.after = b""
        self.error = None
        self.ready = threading.Event()
        self.finished = threading.Event()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.srv.settimeout(8)

    def run(self):
        self.ready.set()
        conn = None
        try:
            conn, _ = self.srv.accept()
            conn.settimeout(8)
            conn.sendall(vnc_win.RFB_VERSION)
            ver = _recvall(conn, 12)
            if ver != vnc_win.RFB_VERSION:
                raise AssertionError("client version " + repr(ver))
            conn.sendall(bytes((len(self.types), *self.types)))
            try:
                self.selected = _recvall(conn, 1)[0]
            except ConnectionError:
                self.selected = None
                return
            if self.selected != 2:
                return
            conn.sendall(CHALLENGE)
            self.response = _recvall(conn, 16)
            conn.sendall(b"\x00\x00\x00\x00")
            self.after = _recvall(conn, 5)
            conn.sendall(b"PONG!")
        except Exception as exc:
            self.error = exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            try:
                self.srv.close()
            except OSError:
                pass
            self.finished.set()


class ClientWS:
    def __init__(self, sock, initial=b""):
        self.sock = sock
        self._buf = bytearray(initial)
        self._app = bytearray()

    def _take(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("eof")
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_data(self):
        while True:
            hdr = self._take(2)
            b0, b1 = hdr[0], hdr[1]
            opcode = b0 & 0x0F
            length = b1 & 0x7F
            if length == 126:
                length = int.from_bytes(self._take(2), "big")
            elif length == 127:
                length = int.from_bytes(self._take(8), "big")
            payload = self._take(length) if length else b""
            if opcode == 0x9:
                self.send(0xA, payload)
                continue
            if opcode in (0xA,):
                continue
            if opcode == 0x8:
                return None
            if opcode in (0x1, 0x2):
                return payload

    def recv_exact(self, n):
        while len(self._app) < n:
            chunk = self.read_data()
            if not chunk:
                raise ConnectionError("closed")
            self._app += chunk
        out = bytes(self._app[:n])
        del self._app[:n]
        return out

    def send(self, opcode, payload: bytes):
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        n = len(payload)
        header = bytes((0x80 | opcode, 0x80 | n))
        if n >= 126:
            header = bytes((0x80 | opcode, 0x80 | 126)) + n.to_bytes(2, "big")
        self.sock.sendall(header + mask + masked)


class VncCryptoTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.vk = os.urandom(32)
        self.keyfile = self.root / "vault.key"
        self.keyfile.write_text(base64.b64encode(self.vk).decode("ascii"))
        self.patches = [
            patch.object(server, "DATA", self.data),
            patch.dict(os.environ, {"NULLINK_VAULT_KEY_FILE": str(self.keyfile)}, clear=False),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._td.cleanup()

    def test_des_challenge_matches_independent_vector(self):
        got = vnc_win.vnc_des_response(PASSWORD.encode(), CHALLENGE)
        key = bytes(int(f"{b:08b}"[::-1], 2) for b in PASSWORD.encode().ljust(8, b"\x00"))
        enc = Cipher(algorithms.TripleDES(key), modes.ECB()).encryptor()
        expect = enc.update(CHALLENGE) + enc.finalize()
        self.assertEqual(got, DES_RESPONSE)
        self.assertEqual(got, expect)
        self.assertEqual(len(got), 16)

    def test_picks_type_2_from_ultravnc_list(self):
        self.assertEqual(vnc_win.pick_security_type([17, 117, 2]), 2)
        self.assertEqual(vnc_win.pick_security_type([2, 17, 117]), 2)
        self.assertEqual(vnc_win.pick_security_type([17, 2, 117]), 2)
        self.assertIsNone(vnc_win.pick_security_type([17, 117]))

    def test_default_target(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NULLINK_VNC_NULLWIN1", None)
            self.assertEqual(vnc_win.nullwin1_target(), ("100.113.198.24", 5900))
        with patch.dict(os.environ, {"NULLINK_VNC_NULLWIN1": "127.0.0.1:5901"}):
            self.assertEqual(vnc_win.nullwin1_target(), ("127.0.0.1", 5901))

    def test_encrypt_decrypt_clear_round_trip_hides_plaintext(self):
        saved = vnc_win.save_password(PASSWORD)
        self.assertTrue(saved["configured"])
        self.assertNotIn("password", saved)
        self.assertNotIn(PASSWORD, str(saved))
        raw = vnc_win.cred_path().read_bytes()
        self.assertNotIn(PASSWORD.encode(), raw)
        self.assertEqual(stat.S_IMODE(vnc_win.cred_path().stat().st_mode), 0o600)
        self.assertEqual(vnc_win.load_password(), PASSWORD.encode())
        # The vault key itself is not the AES key: same nonce/AAD must not open.
        blob = __import__("json").loads(raw)
        nonce = base64.b64decode(blob["n"])
        ct = base64.b64decode(blob["c"])
        with self.assertRaises(Exception):
            AESGCM(self.vk).decrypt(nonce, ct, vnc_win.VNC_AAD)
        self.assertNotEqual(vnc_win.vnc_subkey(), self.vk)
        cleared = vnc_win.clear_password()
        self.assertFalse(cleared["configured"])
        self.assertFalse(vnc_win.cred_path().exists())
        with self.assertRaises(vnc_win.PasswordMissing):
            vnc_win.load_password()
        audit = (self.data / "vnc_audit.jsonl").read_text()
        self.assertNotIn(PASSWORD, audit)
        self.assertIn("password_saved", audit)
        self.assertIn("password_cleared", audit)

    def test_rejects_long_password(self):
        with self.assertRaises(ValueError):
            vnc_win.save_password("ninechars")
        self.assertFalse(vnc_win.cred_path().exists())


class VncHttpTests(AuthBase):
    def setUp(self):
        super().setUp()
        self.vk = os.urandom(32)
        self.keyfile = server.DATA / "vnc-test-vault.key"
        self.keyfile.parent.mkdir(parents=True, exist_ok=True)
        self.keyfile.write_text(base64.b64encode(self.vk).decode("ascii"))
        self._prev_key = os.environ.get("NULLINK_VAULT_KEY_FILE")
        os.environ["NULLINK_VAULT_KEY_FILE"] = str(self.keyfile)
        self.enable_totp()
        st, _, self.owner = self.login(totp_code())
        self.assertEqual(st, 200, self.owner)
        try:
            vnc_win.cred_path().unlink()
        except FileNotFoundError:
            pass

    def tearDown(self):
        if self._prev_key is None:
            os.environ.pop("NULLINK_VAULT_KEY_FILE", None)
        else:
            os.environ["NULLINK_VAULT_KEY_FILE"] = self._prev_key
        super().tearDown()

    def stepup(self, code):
        return self.req("/api/auth/stepup", "POST", {"code": code}, cookie=self.owner,
                        headers={"Origin": ORIGIN})

    def open_ws(self, cookie=None, origin=ORIGIN, upgrade=True):
        sock = socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=8)
        sock.settimeout(8)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            "GET /vnc/nullwin1/ws HTTP/1.1",
            f"Host: {HTTPS_HOST}",
            "X-Forwarded-For: 198.51.100.10",
            "X-Forwarded-Proto: https",
        ]
        if origin is not None:
            lines.append(f"Origin: {origin}")
        if cookie:
            lines.append(f"Cookie: {cookie}")
        if upgrade:
            lines += [
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Key: {key}",
                "Sec-WebSocket-Version: 13",
            ]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        status = int(head.split(b" ", 2)[1])
        return sock, status, head, rest

    def test_unauthenticated_rejected(self):
        for path, method in (
            ("/vnc/nullwin1", "GET"),
            ("/api/vnc/nullwin1", "GET"),
            ("/api/vnc/nullwin1", "POST"),
            ("/api/vnc/nullwin1", "DELETE"),
        ):
            body = {"password": PASSWORD} if method == "POST" else None
            st, _, js, raw = self.req(path, method, body, headers={"Origin": ORIGIN})
            self.assertIn(st, (401, 403), (path, method, st, js))
            self.assertNotIn(PASSWORD.encode(), raw)
        sock, status, head, _rest = self.open_ws(cookie=None)
        try:
            self.assertEqual(status, 401)
            self.assertNotIn(b"101", head.split(b"\r\n", 1)[0])
        finally:
            sock.close()

    def test_guest_and_bearer_rejected(self):
        req = {"id": "GR-VNC01", "scope": "full", "name": "Guest", "session_minutes": 10}
        value, _rec = server.create_guest_session(req, "198.51.100.20", "test")
        guest = f"{server.COOKIE_NAME}={value}"
        st, _, js, _ = self.req("/api/vnc/nullwin1", cookie=guest)
        self.assertEqual(st, 403, js)
        st, _, _, _ = self.req("/vnc/nullwin1", cookie=guest)
        self.assertEqual(st, 403)
        _tok, plain = server.create_api_token("vnc-probe", ["messages:read"], ["*"])
        st, _, js, _ = self.req("/api/vnc/nullwin1", headers={"Authorization": f"Bearer {plain}"})
        self.assertEqual(st, 403, js)
        st, _, _, _ = self.req("/vnc/nullwin1", headers={"Authorization": f"Bearer {plain}"})
        self.assertEqual(st, 403)

    def test_stepup_required_to_save_and_clear(self):
        self.age_stepup(600)
        st, _, js, raw = self.req("/api/vnc/nullwin1", "POST", {"password": PASSWORD},
                                  cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 403, js)
        self.assertEqual(js["error"], "step_up_required")
        self.assertNotIn(PASSWORD.encode(), raw)
        self.assertFalse(vnc_win.status()["configured"])
        st, _, js, _ = self.stepup(totp_code(1))
        self.assertEqual(st, 200, js)
        st, _, js, raw = self.req("/api/vnc/nullwin1", "POST", {"password": PASSWORD},
                                  cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        self.assertTrue(js["configured"])
        self.assertNotIn("password", js)
        self.assertNotIn(PASSWORD, raw.decode())
        self.assertNotIn(PASSWORD.encode(), vnc_win.cred_path().read_bytes())
        self.age_stepup(600)
        st, _, js, _ = self.req("/api/vnc/nullwin1", "DELETE", cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 403, js)
        self.assertEqual(js["error"], "step_up_required")
        self.assertTrue(vnc_win.status()["configured"])
        st, _, js, _ = self.stepup("ABCDE-23456")
        self.assertEqual(st, 200, js)
        st, _, js, _ = self.req("/api/vnc/nullwin1", "DELETE", cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        self.assertFalse(js["configured"])
        self.assertFalse(vnc_win.cred_path().exists())

    def test_save_requires_origin_and_rejects_long_password(self):
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"password": PASSWORD}, cookie=self.owner)
        self.assertEqual(st, 403, js)
        self.assertEqual(js["error"], "bad_origin")
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"password": "ninechars"},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 400, js)
        self.assertEqual(js["error"], "invalid_password")
        st, _, js, _ = self.req("/api/vnc/nullwin1", cookie=self.owner)
        self.assertEqual(st, 200, js)
        self.assertFalse(js["configured"])
        self.assertNotIn("password", js)

    def test_viewer_and_apps_tile(self):
        st, hdrs, _, raw = self.req("/vnc/nullwin1", cookie=self.owner, headers={"Accept": "text/html"})
        self.assertEqual(st, 200, raw[:200])
        self.assertIn(b"/vnc/nullwin1.js", raw)
        self.assertIn(b"Auto-login settings", raw)
        self.assertNotIn(b"100.113.198.24", raw)
        csp = [v for k, v in hdrs if k.lower() == "content-security-policy"]
        self.assertTrue(csp and "frame-ancestors 'self'" in csp[0])
        st, _, js, _ = self.req("/api/apps", cookie=self.owner)
        self.assertEqual(st, 200)
        tile = next(a for a in js["apps"] if a["id"] == "nullwin1")
        self.assertEqual(tile["embed_url"], "/vnc/nullwin1")
        self.assertTrue(tile["auto_login"])
        self.assertTrue(tile["enabled"])
        st, _, _, raw = self.req("/vendor/novnc/core/rfb.js")
        self.assertEqual(st, 200)
        self.assertIn(b"export default class RFB", raw)
        st, _, js, _ = self.req("/vendor/novnc/../../server.py")
        self.assertIn(st, (400, 404))

    def test_ws_rejects_bad_origin_and_missing_password(self):
        called = []

        def boom():
            called.append(1)
            raise AssertionError("upstream should not be contacted")

        with patch.object(vnc_win, "nullwin1_target", boom):
            sock, status, _, _ = self.open_ws(cookie=self.owner, origin="https://evil.example")
            sock.close()
            self.assertEqual(status, 403)
            sock, status, _, _ = self.open_ws(cookie=self.owner, origin=None)
            sock.close()
            self.assertEqual(status, 403)
            sock, status, _head, rest = self.open_ws(cookie=self.owner)
            try:
                if b"vnc_password_required" not in rest:
                    rest += sock.recv(4096)
            finally:
                sock.close()
            self.assertEqual(status, 409)
            self.assertIn(b"vnc_password_required", rest)
        self.assertEqual(called, [])

    def test_ws_proxy_answers_vnc_auth_for_ultravnc_types(self):
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"password": PASSWORD},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        mock = MockRfb(types=(17, 117, 2))
        mock.start()
        self.assertTrue(mock.ready.wait(2))
        sock = None
        try:
            with patch.object(vnc_win, "nullwin1_target", lambda: ("127.0.0.1", mock.port)):
                sock, status, _head, rest = self.open_ws(cookie=self.owner)
                self.assertEqual(status, 101, _head)
                ws = ClientWS(sock, rest)
                self.assertEqual(ws.recv_exact(12), b"RFB 003.008\n")
                ws.send(0x2, b"RFB 003.008\n")
                self.assertEqual(ws.recv_exact(2), bytes((1, 1)))
                ws.send(0x2, b"\x01")
                self.assertEqual(ws.recv_exact(4), b"\x00\x00\x00\x00")
                ws.send(0x2, b"\x01PING")
                self.assertEqual(ws.recv_exact(5), b"PONG!")
        finally:
            if sock is not None:
                sock.close()
        self.assertTrue(mock.finished.wait(5))
        self.assertIsNone(mock.error, mock.error)
        self.assertEqual(mock.selected, 2)
        self.assertEqual(mock.response, DES_RESPONSE)
        self.assertEqual(mock.after, b"\x01PING")

    def test_ws_proxy_fails_when_type_2_missing(self):
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"password": PASSWORD},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        mock = MockRfb(types=(17, 117))
        mock.start()
        self.assertTrue(mock.ready.wait(2))
        sock = None
        try:
            with patch.object(vnc_win, "nullwin1_target", lambda: ("127.0.0.1", mock.port)):
                sock, status, _head, rest = self.open_ws(cookie=self.owner)
                self.assertEqual(status, 101, _head)
                ws = ClientWS(sock, rest)
                self.assertEqual(ws.recv_exact(12), b"RFB 003.008\n")
                ws.send(0x2, b"RFB 003.008\n")
                self.assertEqual(ws.recv_exact(2), bytes((1, 1)))
                ws.send(0x2, b"\x01")
                result = ws.recv_exact(4)
                self.assertNotEqual(result, b"\x00\x00\x00\x00")
        finally:
            if sock is not None:
                sock.close()
        self.assertTrue(mock.finished.wait(5))
        self.assertIsNone(mock.selected)


if __name__ == "__main__":
    unittest.main()
