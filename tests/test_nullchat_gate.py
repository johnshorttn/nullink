"""Nullink gate: off by default, owner session and nullchat:use only, secret forwarded."""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import nullvault
import server
from tests.test_auth import AuthBase, totp_code

SEEN = []


class FakeHub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _capture(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        SEEN.append({
            "path": self.path,
            "method": self.command,
            "body": body.decode() if body else "",
            **{k: v for k, v in self.headers.items() if k.startswith("X-Nullchat") or k == "Idempotency-Key"},
        })

    def _json(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._capture()
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/v1/rooms/") and path.endswith("/stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"id: 1\nevent: message\ndata: {\"ok\": true}\n\n")
            return
        self._json({"ok": True})

    def do_POST(self):
        self._capture()
        self._json({"ok": True})

    def do_PATCH(self):
        self._capture()
        self._json({"ok": True})


class NullchatGateTests(AuthBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), FakeHub)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.secret_file = cls.root / "nullchat-gate.secret"
        cls.secret_file.write_text("nullchat-gate-test")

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
        return patch.dict(os.environ, {
            "NULLCHAT_UPSTREAM": f"http://127.0.0.1:{self.up.server_address[1]}",
            "NULLCHAT_GATE_SECRET_FILE": str(self.secret_file),
        })

    def test_off_by_default_and_portal_host_stays_404(self):
        _st, _js, cookie = self.login(totp_code())
        os.environ.pop("NULLCHAT_UPSTREAM", None)
        status, _hdrs, _js, _raw = self.req("/nullchat/api/v1/rooms", cookie=cookie)
        self.assertEqual(status, 404)
        self.assertEqual(SEEN, [])
        with self._on():
            status, *_ = self.req("/nullchat/api/v1/rooms", cookie=cookie, host="nullverse.cloud")
        self.assertEqual(status, 404)
        self.assertEqual(SEEN, [])

    def test_owner_session_is_john_and_post_needs_origin(self):
        _st, _js, cookie = self.login(totp_code())
        origin = server.SSH_ALLOWED_ORIGINS[1]
        with self._on():
            status, *_ = self.req("/nullchat/api/v1/rooms")
            self.assertEqual(status, 401)
            status, *_ = self.req("/nullchat/api/v1/rooms?after=1", cookie=cookie)
            self.assertEqual(status, 200)
            self.assertEqual(SEEN[-1]["X-Nullchat-User"], "john")
            self.assertEqual(SEEN[-1]["X-Nullchat-Kind"], "admin")
            self.assertEqual(SEEN[-1]["X-Nullchat-Gate"], "nullchat-gate-test")
            self.assertEqual(SEEN[-1]["path"], "/api/v1/rooms?after=1")
            status, *_ = self.req("/nullchat/api/v1/rooms", "POST", body={"name": "Plan"}, cookie=cookie,
                                  headers={"Origin": "https://evil.example"})
            self.assertEqual(status, 403)
            self.assertEqual(len(SEEN), 1)
            status, *_ = self.req(
                "/nullchat/api/v1/rooms/room_aabbccddeeff0011/messages", "POST",
                body={"text": "hi", "idempotency_key": "client-key-9"},
                cookie=cookie, headers={"Origin": origin, "Idempotency-Key": "client-key-9"},
            )
        self.assertEqual(status, 200)
        self.assertEqual(SEEN[-1]["method"], "POST")
        self.assertEqual(SEEN[-1]["Idempotency-Key"], "client-key-9")
        self.assertIn("hi", SEEN[-1]["body"])

    def test_bearer_scope_and_guest_refused(self):
        rec = {"id": "tok1", "name": "John Phone", "scopes": ["nullchat:use"], "sessions": []}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: rec if t == "device-token" else None):
            status, *_ = self.req("/nullchat/api/v1/cost", headers={"Authorization": "Bearer device-token"})
            self.assertEqual(status, 200)
            self.assertEqual((SEEN[-1]["X-Nullchat-User"], SEEN[-1]["X-Nullchat-Kind"]), ("john-phone", "owner"))
        other = {"id": "tok2", "name": "Morc", "scopes": ["messages:read"], "sessions": []}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: other):
            status, _h, body, _r = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer other"})
        self.assertEqual(status, 403)
        self.assertEqual(body.get("missing_scopes"), ["nullchat:use"])
        with self._on(), patch.object(
            server, "get_session",
            lambda tok, touch=True: {"id": "g", "method": "guest", "scope": "full"} if tok == "guesttok" else None,
        ):
            before = len(SEEN)
            status, *_ = self.req("/nullchat/api/v1/rooms", cookie="__Host-nullink_session=guesttok")
        self.assertEqual(status, 403)
        self.assertEqual(len(SEEN), before)

    def _seed_device(self, token, device_id="dev_0123456789abcdef", kind="register", reason=None):
        nullvault.server = server
        reg = server.DATA / "nullvault" / "devices.jsonl"
        if kind == "register" and reg.exists():
            reg.unlink()
        fields = {"device_id": device_id}
        if kind == "register":
            fields.update(token_sha256=nullvault.sha256_hex(token.encode()), install_id="install-1",
                          pubkey_spki="AA", device={"name": "Pixel 9", "model": "Pixel 9"},
                          attestation={"attested_ids": {}}, apk={}, state={}, assurance="full")
        elif reason:
            fields["reason"] = reason
        nullvault.registry_append(kind, **fields)

    def test_device_token_accepted_revoked_missing_and_not_a_global_credential(self):
        token = "nvd_test-device-token-not-real"
        self._seed_device(token)
        with self._on():
            status, *_ = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer " + token})
            self.assertEqual(status, 200)
            self.assertEqual(SEEN[-1]["X-Nullchat-Kind"], "owner")
            self.assertEqual(SEEN[-1]["X-Nullchat-User"], "dev_0123456789abcdef")
            self.assertEqual(SEEN[-1]["X-Nullchat-Ref"], "device:dev_0123456789abcdef")
            # The phone posts messages. It does not send a browser Origin.
            status, *_ = self.req(
                "/nullchat/api/v1/rooms/room_aabbccddeeff0011/messages", "POST",
                body={"text": "hi from the phone"}, headers={"Authorization": "Bearer " + token},
            )
            self.assertEqual(status, 200)
            self.assertEqual(SEEN[-1]["method"], "POST")
            # The same token is not a Nullink session for other routes.
            seen = len(SEEN)
            status, _, js, _ = self.req("/api/messages", headers={"Authorization": "Bearer " + token})
            self.assertEqual(status, 401)
            self.assertEqual(len(SEEN), seen)
            # Unknown device.
            seen = len(SEEN)
            status, _, js, _ = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer nvd_not-a-registered-device"})
            self.assertEqual((status, js.get("error")), (401, "unauthorized"))
            self.assertEqual(len(SEEN), seen)
            # No credential at all.
            status, _, js, _ = self.req("/nullchat/api/v1/cost")
            self.assertEqual((status, js.get("error")), (401, "unauthorized"))
        # Revoked after a real registration: the vault's revoke row, not a deleted file.
        self._seed_device(token)
        self._seed_device(token, kind="revoke")
        with self._on():
            seen = len(SEEN)
            status, _, js, _ = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer " + token})
        self.assertEqual((status, js.get("error"), js.get("wipe")), (403, "revoked", True))
        self.assertEqual(len(SEEN), seen)
        # Flagged is not active either.
        self._seed_device(token)
        self._seed_device(token, kind="flag", reason="review")
        with self._on():
            seen = len(SEEN)
            status, _, js, _ = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 403)
        self.assertEqual(js.get("error"), "flagged")
        self.assertEqual(len(SEEN), seen)

    def test_wrong_scope_bearer_is_still_refused(self):
        rec = {"id": "tok2", "name": "Morc", "scopes": ["messages:read"], "sessions": []}
        with self._on(), patch.object(server, "lookup_bearer_token", lambda t: rec if t == "bot-token" else None):
            seen = len(SEEN)
            status, _, js, _ = self.req("/nullchat/api/v1/rooms", headers={"Authorization": "Bearer bot-token"})
        self.assertEqual(status, 403)
        self.assertEqual(js.get("missing_scopes"), ["nullchat:use"])
        self.assertEqual(len(SEEN), seen)

    def test_sse_is_proxied(self):
        _st, _js, cookie = self.login(totp_code())
        with self._on():
            status, _h, _js, raw = self.req("/nullchat/api/v1/rooms/room_aabbccddeeff0011/stream?after=3", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(b"event: message", raw)
        self.assertEqual(SEEN[-1]["path"], "/api/v1/rooms/room_aabbccddeeff0011/stream?after=3")


if __name__ == "__main__":
    unittest.main()
