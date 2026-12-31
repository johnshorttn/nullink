"""nullwin1 noVNC: encrypted password, step-up, and the RFB WebSocket proxy.

The proxy must pick security type 2 from UltraVNC's list (17, 117, 2) and
answer the DES challenge itself. The browser is only offered type None.
"""
import base64
import json
import os
import socket
import stat
import threading
import time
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
        self.assertIn("credentials_saved", audit)
        self.assertIn("password_cleared", audit)

    def test_rejects_long_password(self):
        with self.assertRaises(ValueError):
            vnc_win.save_password("ninechars")
        self.assertFalse(vnc_win.cred_path().exists())

    def test_legacy_v1_blob_is_vnc_only(self):
        nonce = b"\x11" * 12
        ct = AESGCM(vnc_win.vnc_subkey()).encrypt(nonce, PASSWORD.encode(), vnc_win.VNC_AAD)
        vnc_win.cred_path().parent.mkdir(parents=True, exist_ok=True)
        vnc_win.cred_path().write_text(json.dumps({
            "v": 1, "alg": "AES-256-GCM",
            "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ct).decode(),
            "updated_at": "2020-01-01T00:00:00Z",
        }), encoding="utf-8")
        self.assertEqual(vnc_win.load_password(), PASSWORD.encode())
        st = vnc_win.status()
        self.assertTrue(st["configured"])
        self.assertTrue(st["vnc_password_configured"])
        self.assertFalse(st["windows_password_configured"])
        self.assertEqual(st["windows_wake"], "ctrl_alt_del")
        self.assertNotIn(PASSWORD, json.dumps(st))

    def test_passwords_update_and_clear_independently(self):
        vnc_win.apply_update({"vnc_password": PASSWORD, "windows_wake": "ctrl_alt_del"})
        vnc_win.apply_update({"windows_password": "WinPass1!", "windows_wake": "space"})
        raw = vnc_win.cred_path().read_text(encoding="utf-8")
        self.assertNotIn(PASSWORD, raw)
        self.assertNotIn("WinPass1!", raw)
        secrets_doc = vnc_win.decrypt_secrets(json.loads(raw))
        self.assertEqual(secrets_doc["vnc_password"], PASSWORD)
        self.assertEqual(secrets_doc["windows_password"], "WinPass1!")
        self.assertEqual(secrets_doc["windows_wake"], "space")
        st = vnc_win.status()
        self.assertTrue(st["vnc_password_configured"])
        self.assertTrue(st["windows_password_configured"])
        self.assertEqual(st["windows_wake"], "space")
        self.assertNotIn(PASSWORD, json.dumps(st))
        self.assertNotIn("WinPass1!", json.dumps(st))
        vnc_win.apply_update({"clear_windows_password": True})
        self.assertEqual(vnc_win.load_password(), PASSWORD.encode())
        self.assertFalse(vnc_win.status()["windows_password_configured"])
        self.assertTrue(vnc_win.status()["vnc_password_configured"])
        vnc_win.apply_update({"vnc_password": "otherpw"})
        secrets_doc = vnc_win.decrypt_secrets(json.loads(vnc_win.cred_path().read_text()))
        self.assertEqual(secrets_doc["vnc_password"], "otherpw")
        self.assertEqual(secrets_doc["windows_password"], "")
        vnc_win.apply_update({"clear_vnc_password": True})
        self.assertFalse(vnc_win.cred_path().exists())

    def _events(self, plan):
        out = []
        for frame, pause in plan:
            self.assertEqual(len(frame), 8)
            self.assertEqual(frame[0], 4)
            out.append((frame[1], int.from_bytes(frame[4:8], "big"), pause))
        return out

    def test_login_plan_wake_modes_and_shift(self):
        none = self._events(vnc_win.plan_windows_login("A!", "none"))
        self.assertEqual(none, [
            (1, ord("A"), 0.0),
            (0, ord("A"), vnc_win.KEY_PAUSE),
            (1, ord("!"), 0.0),
            (0, ord("!"), vnc_win.KEY_PAUSE),
            (1, vnc_win.XK_RETURN, 0.0),
            (0, vnc_win.XK_RETURN, 0.0),
        ])
        self.assertNotIn(vnc_win.XK_SHIFT_L, [item[1] for item in none])
        space = self._events(vnc_win.plan_windows_login("a", "space"))
        self.assertEqual(space[0], (1, vnc_win.XK_SPACE, 0.0))
        self.assertEqual(space[1], (0, vnc_win.XK_SPACE, 0.6))
        self.assertEqual(space[2:4], [(1, ord("a"), 0.0), (0, ord("a"), vnc_win.KEY_PAUSE)])
        cad = self._events(vnc_win.plan_windows_login("a", "ctrl_alt_del"))
        self.assertEqual(cad[:6], [
            (1, vnc_win.XK_CONTROL_L, 0.0),
            (1, vnc_win.XK_ALT_L, 0.0),
            (1, vnc_win.XK_DELETE, 0.0),
            (0, vnc_win.XK_DELETE, 0.0),
            (0, vnc_win.XK_ALT_L, 0.0),
            (0, vnc_win.XK_CONTROL_L, 0.8),
        ])
        plain = self._events(vnc_win.plan_windows_login("b", "none"))
        self.assertEqual(plain[0], (1, ord("b"), 0.0))
        self.assertNotIn(vnc_win.XK_SHIFT_L, [item[1] for item in plain])
        named = self._events(vnc_win.plan_windows_login("a", "none", username="Ab", type_username=True))
        self.assertEqual(named, [
            (1, ord("A"), 0.0),
            (0, ord("A"), vnc_win.KEY_PAUSE),
            (1, ord("b"), 0.0),
            (0, ord("b"), vnc_win.KEY_PAUSE),
            (1, vnc_win.XK_TAB, 0.0),
            (0, vnc_win.XK_TAB, vnc_win.KEY_PAUSE),
            (1, ord("a"), 0.0),
            (0, ord("a"), vnc_win.KEY_PAUSE),
            (1, vnc_win.XK_RETURN, 0.0),
            (0, vnc_win.XK_RETURN, 0.0),
        ])

    def test_password_keysyms_are_the_characters_themselves(self):
        password = 'Ab1!@#$%^&*()_+{}|:"<>?~'
        events = self._events(vnc_win.plan_password_entry(password))
        expected = []
        for ch in password:
            expected.append((1, ord(ch), 0.0))
            expected.append((0, ord(ch), vnc_win.KEY_PAUSE))
        expected.append((1, vnc_win.XK_RETURN, 0.0))
        expected.append((0, vnc_win.XK_RETURN, 0.0))
        self.assertEqual(events, expected)
        self.assertNotIn(vnc_win.XK_SHIFT_L, [item[1] for item in events])

    def test_multiple_accounts_keep_blank_password_and_hide_secrets(self):
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "AdminSecret1",
            "type_username": False, "make_default": True,
        }})
        vnc_win.apply_update({"account": {
            "username": "john", "password": "OtherSecret2",
            "type_username": True, "make_default": False,
        }})
        st = vnc_win.status()
        self.assertEqual([a["username"] for a in st["windows_accounts"]], ["Administrator", "john"])
        self.assertTrue(all(a["password_configured"] for a in st["windows_accounts"]))
        self.assertTrue(st["windows_accounts"][0]["is_default"])
        self.assertFalse(st["windows_accounts"][0]["type_username"])
        self.assertTrue(st["windows_accounts"][1]["type_username"])
        dumped = json.dumps(st)
        self.assertNotIn("AdminSecret1", dumped)
        self.assertNotIn("OtherSecret2", dumped)
        john_id = st["windows_accounts"][1]["id"]
        vnc_win.apply_update({"account": {"id": john_id, "username": "john", "password": "", "type_username": True}})
        secrets_doc = vnc_win.decrypt_secrets(json.loads(vnc_win.cred_path().read_text(encoding="utf-8")))
        john = next(a for a in secrets_doc["windows_accounts"] if a["id"] == john_id)
        self.assertEqual(john["password"], "OtherSecret2")
        vnc_win.apply_update({"default_account_id": john_id})
        self.assertEqual(vnc_win.status()["default_account_id"], john_id)
        vnc_win.apply_update({"remove_account_id": john_id})
        left = vnc_win.status()["windows_accounts"]
        self.assertEqual([a["username"] for a in left], ["Administrator"])
        self.assertFalse(left[0]["is_default"])
        self.assertEqual(vnc_win.status()["default_account_id"], "")
        raw = vnc_win.cred_path().read_text(encoding="utf-8")
        self.assertNotIn("AdminSecret1", raw)
        self.assertNotIn("OtherSecret2", raw)

    def test_legacy_windows_password_becomes_an_account(self):
        payload = json.dumps({
            "vnc_password": PASSWORD,
            "windows_password": "LegacyWin1",
            "windows_wake": "space",
        }).encode()
        nonce = os.urandom(12)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AES
        ct = _AES(vnc_win.vnc_subkey()).encrypt(nonce, payload, vnc_win.VNC_AAD)
        vnc_win.cred_path().parent.mkdir(parents=True, exist_ok=True)
        vnc_win.cred_path().write_text(json.dumps({
            "v": 2, "alg": "AES-256-GCM", "kdf": "hkdf-sha256",
            "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ct).decode(),
            "updated_at": "2026-01-01T00:00:00Z",
        }), encoding="utf-8")
        st = vnc_win.status()
        self.assertEqual(st["windows_wake"], "space")
        self.assertTrue(st["windows_password_configured"])
        self.assertEqual(len(st["windows_accounts"]), 1)
        self.assertEqual(st["windows_accounts"][0]["username"], "")
        self.assertFalse(st["windows_accounts"][0]["type_username"])
        self.assertTrue(st["windows_accounts"][0]["is_default"])
        self.assertNotIn("LegacyWin1", json.dumps(st))
        login = vnc_win.load_windows_login()
        self.assertEqual(login["password"], "LegacyWin1")
        self.assertFalse(login["type_username"])

    def test_detect_parser_rejects_failed_and_empty_console_queries(self):
        live_failure = (
            "console_user=\n"
            "logonui=1\n"
            "last_user=.\\Administrator\n"
            "hide_last=0\n"
        )
        parsed = vnc_win.parse_detect_output(live_failure)
        self.assertFalse(parsed["ok"])
        denied = vnc_win.parse_detect_output("status=error\nreason=console_query_denied\n")
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["reason"], "console_query_denied")
        empty = vnc_win.parse_detect_output(
            "status=ok\nsigned_out=0\nsession_lock=locked\nconsole_user=\n"
            "last_user=Administrator\nhide_last=0\n"
        )
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["reason"], "console_user_unknown")
        locked = vnc_win.parse_detect_output(
            "status=ok\nsigned_out=0\nsession_lock=locked\n"
            "console_user=WIN\\Administrator\nconnect_state=0\n"
            "last_user=.\\Administrator\nhide_last=0\n"
        )
        self.assertTrue(locked["ok"])
        self.assertEqual(locked["console_user"], "WIN\\Administrator")
        self.assertEqual(locked["session_lock"], "locked")
        unlocked = vnc_win.parse_detect_output(
            "status=ok\nsigned_out=0\nsession_lock=unlocked\n"
            "console_user=.\\Administrator\nlast_user=.\\Administrator\nhide_last=0\n"
        )
        self.assertTrue(unlocked["ok"])
        self.assertEqual(unlocked["session_lock"], "unlocked")
        signed_out = vnc_win.parse_detect_output(
            "status=ok\nsigned_out=1\nsession_lock=signed_out\nconsole_user=\n"
            "last_user=\nhide_last=1\n"
        )
        self.assertTrue(signed_out["ok"])
        self.assertTrue(signed_out["signed_out"])

    def test_ssh_detect_sends_script_on_stdin(self):
        key = Path("/tmp/nullwin1-detect-test-key")
        key.write_text("not-a-real-key\n", encoding="utf-8")
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["input"] = kwargs.get("input")
            class Proc:
                returncode = 1
                stdout = ""
                stderr = "The command line is too long.\r\n"
            return Proc()

        prev_user = os.environ.get("NULLINK_VNC_NULLWIN1_SSH_USER")
        prev_key = os.environ.get("NULLINK_VNC_NULLWIN1_SSH_KEY")
        os.environ["NULLINK_VNC_NULLWIN1_SSH_USER"] = "nullcheck"
        os.environ["NULLINK_VNC_NULLWIN1_SSH_KEY"] = str(key)
        try:
            with patch("subprocess.run", fake_run):
                result = vnc_win.ssh_detect()
        finally:
            if prev_user is None:
                os.environ.pop("NULLINK_VNC_NULLWIN1_SSH_USER", None)
            else:
                os.environ["NULLINK_VNC_NULLWIN1_SSH_USER"] = prev_user
            if prev_key is None:
                os.environ.pop("NULLINK_VNC_NULLWIN1_SSH_KEY", None)
            else:
                os.environ["NULLINK_VNC_NULLWIN1_SSH_KEY"] = prev_key
            key.unlink(missing_ok=True)
        self.assertEqual(result, {"ok": False, "reason": "detect_script_failed"})
        self.assertEqual(seen["input"], vnc_win._DETECT_PS)
        self.assertLess(len(seen["cmd"][-1]), 2000)
        self.assertNotIn("EncodedCommand", " ".join(seen["cmd"]))

    def test_decide_signin_refuses_unlocked_and_unconfirmed_empty_user(self):
        unlocked = vnc_win.decide_signin("Administrator", {
            "ok": True, "console_user": ".\\Administrator", "signed_out": False,
            "session_lock": "unlocked", "last_user": "Administrator", "hide_last": False,
        })
        self.assertEqual(unlocked["action"], "refuse")
        self.assertIn("unlocked", unlocked["message"])
        # The live bug: WMI access denied left console_user empty while LogonUI ran.
        stale = vnc_win.decide_signin("Administrator", {
            "ok": True, "console_user": "", "logonui": True,
            "last_user": ".\\Administrator", "hide_last": False,
        })
        self.assertEqual(stale["action"], "refuse")
        denied = vnc_win.decide_signin("Administrator", {
            "ok": False, "reason": "console_query_denied",
        })
        self.assertEqual(denied["action"], "refuse")
        self.assertIn("Couldn't read the console session", denied["message"])
        failed = vnc_win.decide_signin("Administrator", {
            "ok": False, "reason": "detect_script_failed",
        })
        self.assertEqual(failed["action"], "refuse")
        self.assertIn("could not run", failed["message"])

    def test_detect_remote_command_stays_short_and_launch_failures_are_clear(self):
        remote = vnc_win.DETECT_REMOTE_COMMAND
        self.assertLess(len(remote), 2000)
        self.assertNotIn("EncodedCommand", remote)
        self.assertNotIn("$", remote)
        argv = vnc_win.detect_ssh_argv("nullcheck", "100.113.198.24", "22", "/tmp/nullwin1-test-key")
        self.assertEqual(argv[-1], remote)
        self.assertIn("-T", argv)
        self.assertEqual(
            vnc_win.classify_detect_failure(1, "", "The command line is too long.\r\n"),
            "detect_script_failed",
        )
        self.assertEqual(
            vnc_win.classify_detect_failure(
                1, "", "'powershell' is not recognized as an internal or external command\r\n"),
            "detect_script_failed",
        )
        self.assertEqual(vnc_win.classify_detect_failure(255, "", "Connection timed out"), "unreachable")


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

    def open_ws(self, cookie=None, origin=ORIGIN, upgrade=True, path="/vnc/nullwin1/ws"):
        sock = socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=8)
        sock.settimeout(8)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            f"GET {path} HTTP/1.1",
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

    def test_http_fields_are_independent_and_stepup_gated(self):
        self.age_stepup(600)
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"windows_password": "WinPass1!"},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 403, js)
        self.assertEqual(js["error"], "step_up_required")
        st, _, js, _ = self.stepup(totp_code(1))
        self.assertEqual(st, 200, js)
        st, _, js, raw = self.req(
            "/api/vnc/nullwin1", "POST",
            {"vnc_password": PASSWORD, "windows_password": "WinPass1!", "windows_wake": "space"},
            cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        self.assertTrue(js["configured"])
        self.assertTrue(js["vnc_password_configured"])
        self.assertTrue(js["windows_password_configured"])
        self.assertEqual(js["windows_wake"], "space")
        self.assertNotIn("WinPass1!", raw.decode())
        self.assertNotIn(PASSWORD, raw.decode())
        self.assertNotIn("WinPass1!", vnc_win.cred_path().read_text(encoding="utf-8"))
        self.age_stepup(600)
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"clear_windows_password": True},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 403, js)
        st, _, js, _ = self.stepup("ABCDE-23456")
        self.assertEqual(st, 200, js)
        st, _, js, _ = self.req("/api/vnc/nullwin1", "POST", {"clear_windows_password": True},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        self.assertFalse(js["windows_password_configured"])
        self.assertTrue(js["vnc_password_configured"])
        secrets_doc = vnc_win.decrypt_secrets(json.loads(vnc_win.cred_path().read_text(encoding="utf-8")))
        self.assertEqual(secrets_doc["vnc_password"], PASSWORD)
        self.assertEqual(secrets_doc["windows_password"], "")

    def test_windows_login_rejected_without_a_session(self):
        st, _, js, raw = self.req("/api/vnc/nullwin1/windows-login", "POST",
                                  {"connection": "abcdef12345678"}, headers={"Origin": ORIGIN})
        self.assertEqual(st, 401, js)
        self.assertNotIn(b"password", raw.lower())

    def test_windows_login_injects_key_events(self):
        st, _, js, _ = self.req(
            "/api/vnc/nullwin1", "POST",
            {"vnc_password": PASSWORD, "windows_wake": "ctrl_alt_del",
             "account": {"username": "Administrator", "password": "A!", "make_default": True}},
            cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 200, js)
        vnc_win.set_detector(lambda: {
            "ok": True, "console_user": "WIN\\Administrator", "signed_out": False,
            "session_lock": "locked", "last_user": "Administrator", "hide_last": False,
        })
        st, _, js, _ = self.req("/api/vnc/nullwin1/windows-login", "POST",
                                {"connection": "missing-connection"},
                                cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st, 404, js)
        st, _, js, _ = self.req("/api/vnc/nullwin1/windows-login", "POST",
                                {"connection": "missing-connection"}, cookie=self.owner)
        self.assertEqual(st, 403, js)
        self.assertEqual(js["error"], "bad_origin")

        mock = CaptureRfb()
        mock.start()
        self.assertTrue(mock.ready.wait(2))
        conn = "conn-token-abc123"
        sock = None
        try:
            with patch.object(vnc_win, "nullwin1_target", lambda: ("127.0.0.1", mock.port)):
                sock, status, _head, rest = self.open_ws(
                    cookie=self.owner, path=f"/vnc/nullwin1/ws?c={conn}")
                self.assertEqual(status, 101, _head)
                ws = ClientWS(sock, rest)
                self.assertEqual(ws.recv_exact(12), b"RFB 003.008\n")
                ws.send(0x2, b"RFB 003.008\n")
                self.assertEqual(ws.recv_exact(2), bytes((1, 1)))
                ws.send(0x2, b"\x01")
                self.assertEqual(ws.recv_exact(4), b"\x00\x00\x00\x00")

                def push_mark():
                    time.sleep(0.05)
                    ws.send(0x2, b"MARK")

                threading.Thread(target=push_mark, daemon=True).start()
                vnc_win.reset_signin_attempts()
                st, _, js, raw = self.req(
                    "/api/vnc/nullwin1/windows-login", "POST", {"connection": conn},
                    cookie=self.owner, headers={"Origin": ORIGIN})
                self.assertEqual(st, 200, js)
                self.assertTrue(js["sent"])
                self.assertNotIn(b"A!", raw)
                vnc_win.reset_signin_attempts()
                vnc_win.apply_update({"windows_password": "a", "windows_wake": "space"})
                st, _, js, _ = self.req(
                    "/api/vnc/nullwin1/windows-login", "POST", {"connection": conn},
                    cookie=self.owner, headers={"Origin": ORIGIN})
                self.assertEqual(st, 200, js)
                vnc_win.reset_signin_attempts()
                vnc_win.apply_update({"windows_password": "b", "windows_wake": "none"})
                self.age_stepup(600)
                st, _, js, _ = self.req(
                    "/api/vnc/nullwin1/windows-login", "POST", {"connection": conn},
                    cookie=self.owner, headers={"Origin": ORIGIN})
                self.assertEqual(st, 200, js)
                self.assertNotEqual(js.get("error"), "step_up_required")
                added = vnc_win.apply_update({"account": {
                    "username": "Ab", "password": "a", "type_username": True, "make_default": False,
                }})
                named = next(a for a in added["windows_accounts"] if a["username"] == "Ab")
                vnc_win.reset_signin_attempts()
                vnc_win.set_detector(lambda: {
                    "ok": True, "console_user": "", "signed_out": True,
                    "session_lock": "signed_out", "last_user": "", "hide_last": True,
                })
                st, _, js, raw = self.req(
                    "/api/vnc/nullwin1/windows-login", "POST",
                    {"connection": conn, "account_id": named["id"]},
                    cookie=self.owner, headers={"Origin": ORIGIN})
                self.assertEqual(st, 200, js)
                self.assertNotIn(b"Ab", raw)  # username may be absent; password must be
                self.assertNotIn(b"\"a\"", raw)
        finally:
            vnc_win.set_detector(None)
            if sock is not None:
                sock.close()
        self.assertTrue(mock.finished.wait(12))
        self.assertIsNone(mock.error, mock.error)
        self.assertEqual(mock.selected, 2)
        self.assertEqual(mock.response, DES_RESPONSE)
        events, marks = _parse_login_stream(bytes(mock.buf))
        self.assertEqual(marks, 1)
        self.assertEqual(events, [
            (1, vnc_win.XK_CONTROL_L), (1, vnc_win.XK_ALT_L), (1, vnc_win.XK_DELETE),
            (0, vnc_win.XK_DELETE), (0, vnc_win.XK_ALT_L), (0, vnc_win.XK_CONTROL_L),
            (1, ord("A")), (0, ord("A")),
            (1, ord("!")), (0, ord("!")),
            (1, vnc_win.XK_RETURN), (0, vnc_win.XK_RETURN),
            (1, vnc_win.XK_SPACE), (0, vnc_win.XK_SPACE),
            (1, ord("a")), (0, ord("a")),
            (1, vnc_win.XK_RETURN), (0, vnc_win.XK_RETURN),
            (1, ord("b")), (0, ord("b")),
            (1, vnc_win.XK_RETURN), (0, vnc_win.XK_RETURN),
            (1, ord("A")), (0, ord("A")),
            (1, ord("b")), (0, ord("b")),
            (1, vnc_win.XK_TAB), (0, vnc_win.XK_TAB),
            (1, ord("a")), (0, ord("a")),
            (1, vnc_win.XK_RETURN), (0, vnc_win.XK_RETURN),
        ])
        audit = (server.DATA / "vnc_audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("A!", audit)
        self.assertNotIn(PASSWORD, audit)

    def _live_pair(self):
        left, right = socket.socketpair()
        lock = threading.Lock()
        vnc_win.register_live("conn-user-check", "owner-1", left, lock)
        return left, right

    def _drain(self, sock):
        sock.settimeout(0.2)
        buf = bytearray()
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
        except socket.timeout:
            pass
        events, _marks = _parse_login_stream(bytes(buf))
        return events

    def test_user_check_password_only_when_session_matches(self):
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "Secret9", "make_default": True,
        }, "windows_wake": "none"})
        vnc_win.set_detector(lambda: {
            "ok": True, "console_user": ".\\Administrator", "signed_out": False,
            "session_lock": "locked", "last_user": "Administrator", "hide_last": False,
        })
        left, right = self._live_pair()
        try:
            vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            events = self._drain(right)
        finally:
            vnc_win.set_detector(None)
            vnc_win.unregister_live("conn-user-check", vnc_win._live.get("conn-user-check"))
            left.close()
            right.close()
        keysyms = [sym for _down, sym in events]
        self.assertNotIn(vnc_win.XK_TAB, keysyms)
        self.assertIn(vnc_win.XK_RETURN, keysyms)
        self.assertIn((1, ord("S")), events)
        self.assertNotIn(vnc_win.XK_SHIFT_L, keysyms)
        self.assertEqual(vnc_win.normalize_windows_user("DOMAIN\\John"), "john")
        self.assertEqual(vnc_win.normalize_windows_user("john@nullwin1"), "john")

    def test_user_check_refuses_mismatch_and_unknown(self):
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "Secret9", "make_default": True,
        }, "windows_wake": "none"})
        left, right = self._live_pair()
        try:
            vnc_win.set_detector(lambda: {
                "ok": True, "console_user": "other", "signed_out": False,
                "session_lock": "locked", "last_user": "other", "hide_last": False,
            })
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("other", ctx.exception.message)
            self.assertIn("not sending password", ctx.exception.message)
            self.assertEqual(self._drain(right), [])

            vnc_win.set_detector(lambda: {"ok": False, "reason": "unconfigured"})
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("not configured", ctx.exception.message)
            self.assertEqual(self._drain(right), [])
        finally:
            vnc_win.set_detector(None)
            vnc_win.unregister_live("conn-user-check", vnc_win._live.get("conn-user-check"))
            left.close()
            right.close()

    def test_signed_out_types_username_only_when_prompt_confirmed(self):
        vnc_win.apply_update({"account": {
            "username": "john", "password": "pw", "make_default": True,
        }, "windows_wake": "none"})
        vnc_win.set_detector(lambda: {
            "ok": True, "console_user": "", "signed_out": True,
            "session_lock": "signed_out", "last_user": "", "hide_last": True,
        })
        left, right = self._live_pair()
        try:
            vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            events = self._drain(right)
        finally:
            vnc_win.set_detector(None)
            vnc_win.unregister_live("conn-user-check", vnc_win._live.get("conn-user-check"))
            left.close()
            right.close()
        self.assertIn((1, vnc_win.XK_TAB), events)
        self.assertEqual(events[0], (1, ord("j")))

    def test_user_check_refuses_unlocked_desktop_and_failed_query(self):
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "Secret9", "make_default": True,
        }, "windows_wake": "none"})
        left, right = self._live_pair()
        try:
            vnc_win.set_detector(lambda: {
                "ok": True, "console_user": "Administrator", "signed_out": False,
                "session_lock": "unlocked", "last_user": "Administrator", "hide_last": False,
            })
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("unlocked", ctx.exception.message)
            self.assertEqual(self._drain(right), [])

            vnc_win.set_detector(lambda: {
                "ok": True, "console_user": "", "logonui": True,
                "last_user": ".\\Administrator", "hide_last": False,
            })
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("not sending password", ctx.exception.message)
            self.assertEqual(self._drain(right), [])

            vnc_win.set_detector(lambda: {"ok": False, "reason": "console_query_denied"})
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("Couldn't read the console session", ctx.exception.message)
            self.assertEqual(self._drain(right), [])
        finally:
            vnc_win.set_detector(None)
            vnc_win.unregister_live("conn-user-check", vnc_win._live.get("conn-user-check"))
            left.close()
            right.close()

    def test_signin_cooldown_blocks_a_fourth_attempt(self):
        vnc_win.reset_signin_attempts()
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "Secret9", "make_default": True,
        }, "windows_wake": "none"})
        vnc_win.set_detector(lambda: {
            "ok": True, "console_user": "Administrator", "signed_out": False,
            "session_lock": "locked", "last_user": "Administrator", "hide_last": False,
        })
        left, right = self._live_pair()
        try:
            for _ in range(3):
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
                self.assertTrue(self._drain(right))
            with self.assertRaises(vnc_win.SignInRefused) as ctx:
                vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertIn("Too many sign-in attempts", ctx.exception.message)
            self.assertEqual(self._drain(right), [])
            account_id = vnc_win.load_windows_login()["id"]
            old = time.time() - vnc_win.SIGNIN_ATTEMPT_WINDOW - 5
            vnc_win._attempt_path().write_text(
                json.dumps({account_id: [old, old + 1, old + 2]}), encoding="utf-8")
            vnc_win.windows_login("conn-user-check", "owner-1", sleeper=lambda _s: None)
            self.assertTrue(self._drain(right))
        finally:
            vnc_win.set_detector(None)
            vnc_win.reset_signin_attempts()
            vnc_win.unregister_live("conn-user-check", vnc_win._live.get("conn-user-check"))
            left.close()
            right.close()
        audit = (server.DATA / "vnc_audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("Secret9", audit)

    def test_choose_account_when_no_default(self):
        vnc_win.apply_update({"account": {
            "username": "Administrator", "password": "Secret9", "make_default": True,
        }})
        vnc_win.apply_update({"account": {
            "username": "john", "password": "Other9", "make_default": False,
        }})
        vnc_win.apply_update({"clear_default_account": True})
        st = vnc_win.status()
        self.assertEqual(st["default_account_id"], "")
        self.assertFalse(any(a["is_default"] for a in st["windows_accounts"]))
        with self.assertRaises(vnc_win.ChooseAccount) as ctx:
            vnc_win.load_windows_login()
        names = sorted(a["username"] for a in ctx.exception.accounts)
        self.assertEqual(names, ["Administrator", "john"])
        dumped = json.dumps(ctx.exception.accounts)
        self.assertNotIn("Secret9", dumped)
        self.assertNotIn("Other9", dumped)
        st_code, _, js, raw = self.req(
            "/api/vnc/nullwin1/windows-login", "POST", {"connection": "conn-user-check"},
            cookie=self.owner, headers={"Origin": ORIGIN})
        self.assertEqual(st_code, 409, js)
        self.assertEqual(js["error"], "choose_account")
        self.assertNotIn(b"Secret9", raw)


class CaptureRfb(threading.Thread):
    """RFB 003.008 peer that records every byte after a successful type-2 auth."""

    def __init__(self):
        super().__init__(daemon=True)
        self.selected = None
        self.response = None
        self.buf = bytearray()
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
            conn.sendall(bytes((3, 17, 117, 2)))
            self.selected = _recvall(conn, 1)[0]
            conn.sendall(CHALLENGE)
            self.response = _recvall(conn, 16)
            conn.sendall(b"\x00\x00\x00\x00")
            conn.settimeout(3)
            while True:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                self.buf += chunk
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


def _parse_login_stream(buf: bytes):
    events = []
    marks = 0
    i = 0
    while i < len(buf):
        if buf[i:i + 4] == b"MARK":
            marks += 1
            i += 4
            continue
        if i + 8 <= len(buf) and buf[i] == 4:
            events.append((buf[i + 1], int.from_bytes(buf[i + 4:i + 8], "big")))
            i += 8
            continue
        raise AssertionError("corrupt RFB at %s: %s" % (i, buf[i:i + 12].hex()))
    return events, marks


if __name__ == "__main__":
    unittest.main()
