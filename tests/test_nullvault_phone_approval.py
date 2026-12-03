"""DRAFT phone approval (NULLVAULT_PHONE_APPROVAL): every bot vault read/use needs a fingerprint + device-signed
approval from the phone, bound to the exact operation, one use, fail closed. A consumed approval replaces the bot's
TOTP code (John 9:52 PM ET); add-only bot deposits are not gated (9:53 PM ET), only audited + Slack FYI.
FCM push carries only the request id; failures are audited and Slack + polling remain."""
import json
import os
import secrets
import time
from pathlib import Path
from unittest import mock

import nullvault
import nullvault_ext as ext
import nullvault_fcm as fcm
import nullvault_phone_approval as pa
import server
import vault_bot
from tests.test_auth import totp_code
from tests.test_nullvault import ORIGIN
from tests.test_nullvault_stage3 import S3Base
from tests.test_nullvault import SECRET_BODY

TOKEN = "nlvb_" + secrets.token_urlsafe(32)
OTHER = "nlvb_" + secrets.token_urlsafe(32)


class PhoneApprovalTests(S3Base):
    flags = {"NULLVAULT_PHONE_APPROVAL": "1"}

    def setUp(self):
        super().setUp()
        vault_bot.server = server
        pa.bind(nullvault, server)
        pa.limits.clear()
        fcm._access.update(token=None, exp=0.0, key=None)
        p = mock.patch.object(pa, "spawn", side_effect=lambda fn, *a: fn(*a)); p.start(); self.addCleanup(p.stop)
        for f in (vault_bot.tokens_file(), vault_bot.rate_file()):
            f.unlink(missing_ok=True)
        vault_bot.add_token("morc", vault_bot.hash_token(TOKEN))
        vault_bot.add_token("other", vault_bot.hash_token(OTHER))
        self.bot = {"Authorization": f"Bearer {TOKEN}"}

    # ---- helpers
    def read(self, aid=None, code=None, vid=None, headers=None):
        b = {"id": vid or self.entry["id"], "code": code or "000000", "reason": "deploy needs the bank key"}
        if aid:
            b["phone_approval_id"] = aid
        return self.req("/api/vault/bot-read", "POST", b, headers=headers or self.bot)

    def deposit(self, aid=None, body="sk-new-secret", title="New key"):
        b = {"title": title, "body": body}
        if aid:
            b["phone_approval_id"] = aid
        return self.req("/api/vault/deposit", "POST", b, headers=self.bot)

    def pending(self):
        st, _, js, _ = self.req("/api/vault/phone-approvals", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, js)
        return js

    def decide(self, item, decision="approve", **over):
        a = {"id": item["id"], "op_hash": item["op_hash"], "nonce": item["nonce"], "decision": decision}
        a.update(over)
        return self.signed_call(self.dev, "/api/vault/phone-approvals/decide", "op_approve", extra={"op_approval": a})

    def chain(self):
        return [json.loads(l) for l in (nullvault.nv_dir() / pa.LOG).read_text().splitlines()]

    # ---- tests
    def test_flag_off_by_default_changes_nothing(self):
        os.environ.pop("NULLVAULT_PHONE_APPROVAL")
        self.fresh_codes()
        st, _, js, _ = self.read(code=totp_code())
        self.assertEqual(st, 200, js)
        st, _, js, _ = self.req("/api/vault/phone-approvals", headers=self.bearer(self.dev))
        self.assertEqual(st, 404)

    def entries(self, n):
        return [server.save_vault_snippet({"title": f"E{i}", "body": f"secret-{i}", "tags": []})["id"] for i in range(n)]

    def test_read_needs_phone_approval_which_replaces_totp_and_is_one_use(self):
        self.fresh_codes()
        st, _, js, data = self.read(code=totp_code())      # a valid TOTP code alone is NOT enough any more
        self.assertEqual(st, 202, js)
        self.assertEqual(js["error"], "phone_approval_required")
        self.assertNotIn(SECRET_BODY.encode(), data)
        aid = js["approval_id"]
        item = self.pending()["pending"][0]
        self.assertEqual((item["id"], item["action"], item["requester"], item["item_label"]), (aid, "read", "bot:morc", "Bank"))
        self.assertNotIn(SECRET_BODY, json.dumps(self.pending()))
        st, _, js, _ = self.read(aid)                       # still pending
        self.assertEqual((st, js["error"]), (409, "phone_approval_pending"))
        st, js, _, _ = self.decide(item)
        self.assertEqual(st, 200, js)
        st, _, js, _ = self.req("/api/vault/bot-read", "POST", {"id": self.entry["id"], "phone_approval_id": aid}, headers=self.bot)
        self.assertEqual(st, 200, js)                       # no TOTP code needed once the phone approved
        self.assertEqual(js["item"]["body"], SECRET_BODY)
        st, _, js, _ = self.read(aid)                       # one use
        self.assertEqual((st, js["error"]), (403, "approval_used"))
        ev = [r["event"] for r in self.chain() if not r["event"].startswith("push")]
        self.assertEqual(ev, ["request", "approve", "use"])
        self.assertTrue(ext.chain_verify(pa.LOG)[0])
        self.assertNotIn(SECRET_BODY, (nullvault.nv_dir() / pa.LOG).read_text())
        a = [x for x in self.audit_lines() if x["event"] == "bot_read"][-1]
        self.assertEqual(a["unlocked_by"], "phone_approval")
        alerts = " ".join(c.args[0] for c in self.alerts.call_args_list)
        self.assertIn("asks to *read*", alerts)
        self.assertIn("you approved", alerts)
        self.assertNotIn(SECRET_BODY, alerts)

    def audit_lines(self):
        return [json.loads(l) for l in server.VAULT_AUDIT_FILE.read_text().splitlines()]

    def test_flag_off_bot_read_still_needs_totp(self):
        os.environ.pop("NULLVAULT_PHONE_APPROVAL")
        st, *_ = self.req("/api/vault/bot-read", "POST", {"id": self.entry["id"]}, headers=self.bot)
        self.assertEqual(st, 403)

    def test_approval_cannot_be_moved_to_another_item_or_bot(self):
        other = server.save_vault_snippet({"title": "Other", "body": "other-secret", "tags": []})
        _, _, js, _ = self.read()
        aid = js["approval_id"]
        self.decide(self.pending()["pending"][0])
        st, _, js, data = self.read(aid, vid=other["id"])
        self.assertEqual((st, js["error"]), (403, "approval_mismatch"))
        self.assertNotIn(b"other-secret", data)
        st, _, js, _ = self.read(aid, headers={"Authorization": f"Bearer {OTHER}"})
        self.assertEqual((st, js["error"]), (403, "approval_mismatch"))
        self.assertIn("mismatch", [r["event"] for r in self.chain()])
        self.assertEqual(self.read(aid)[0], 200)            # still usable by the right bot for the right item

    def test_deny_and_expiry_fail_closed(self):
        _, _, js, _ = self.read()
        aid = js["approval_id"]
        st, js, _, _ = self.decide(self.pending()["pending"][0], "deny")
        self.assertEqual(st, 200, js)
        self.fresh_codes()
        st, _, js, data = self.read(aid, code=totp_code())  # a TOTP code does not override a denial
        self.assertEqual((st, js["error"]), (403, "phone_denied"))
        self.assertNotIn(SECRET_BODY.encode(), data)
        e2 = self.entries(1)[0]
        aid2 = self.read(vid=e2)[2]["approval_id"]
        real = time.time
        with mock.patch.object(pa, "_now", lambda: real() + pa.TTL_S + 1):
            st, _, js, _ = self.read(aid2, vid=e2)
            self.assertEqual((st, js["error"]), (403, "phone_approval_expired"))
            self.assertEqual(self.pending()["pending"], [])
        self.assertIn("expire", [r["event"] for r in self.chain()])

    def test_decision_must_match_nonce_and_hash_and_is_final(self):
        self.read()
        item = self.pending()["pending"][0]
        st, js, _, _ = self.decide(item, nonce="x" * 32)
        self.assertEqual((st, js["error"]), (409, "approval_mismatch"))
        st, js, _, _ = self.decide(item, op_hash="0" * 64)
        self.assertEqual((st, js["error"]), (409, "approval_mismatch"))
        self.assertEqual(self.decide(item)[0], 200)
        st, js, _, _ = self.decide(item, "deny")
        self.assertEqual((st, js["error"]), (409, "not_pending"))

    def test_decide_needs_device_signature_not_session_or_other_credentials(self):
        self.read()
        item = self.pending()["pending"][0]
        a = {"id": item["id"], "op_hash": item["op_hash"], "nonce": item["nonce"], "decision": "approve"}
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/phone-approvals/decide", "op_approve",
                                        extra={"op_approval": a, "signed_by": "session"})
        self.assertEqual(st, 403)
        for headers, cookie in (({"Authorization": f"Bearer {TOKEN}"}, None), ({"Origin": ORIGIN}, self.owner)):
            st, *_ = self.req("/api/vault/phone-approvals/decide", "POST", {"payload": "", "signature": ""},
                              headers=headers, cookie=cookie)
            self.assertIn(st, (400, 401, 403))
        self.assertEqual(self.pending()["pending"][0]["status"], "pending")

    def test_no_retry_storm_and_rate_limit(self):
        ids = {self.read()[2]["approval_id"] for _ in range(5)}
        self.assertEqual(len(ids), 1)                     # same op reuses its pending request
        es = self.entries(pa.MAX_PENDING_PER_REQUESTER)
        for e in es[:-1]:
            self.assertEqual(self.read(vid=e)[0], 202)
        st, _, js, _ = self.read(vid=es[-1])
        self.assertEqual((st, js["error"]), (429, "rate_limited"))

    def test_three_denials_lock_the_requester(self):
        es = self.entries(pa.DENY_LOCK[0] + 1)
        for e in es[:-1]:
            aid = self.read(vid=e)[2]["approval_id"]
            self.decide([x for x in self.pending()["pending"] if x["id"] == aid][0], "deny")
        st, _, js, _ = self.read(vid=es[-1])
        self.assertEqual((st, js["error"]), (429, "locked"))

    def test_fails_closed_without_an_enrolled_phone(self):
        with mock.patch.object(nullvault, "devices", return_value={}):
            st, _, js, _ = self.read()
        self.assertEqual((st, js["error"]), (503, "phone_approval_unavailable"))

    def test_status_poll_is_scoped_to_the_requester(self):
        aid = self.read()[2]["approval_id"]
        st, _, js, _ = self.req("/api/vault/phone-approvals/status", "POST", {"id": aid}, headers=self.bot)
        self.assertEqual((st, js["status"]), (200, "pending"))
        st, *_ = self.req("/api/vault/phone-approvals/status", "POST", {"id": aid},
                          headers={"Authorization": f"Bearer {OTHER}"})
        self.assertEqual(st, 404)

    def test_owner_web_and_admin_paths_cannot_mint_approvals(self):
        before = (nullvault.nv_dir() / pa.STORE).exists()
        for path in ("/api/vault/phone-approvals", "/api/vault/phone-approvals/decide"):
            st, *_ = self.req(path, "POST", {"id": "pa_" + "0" * 24, "decision": "approve"},
                              cookie=self.owner, headers={"Origin": ORIGIN})
            self.assertIn(st, (400, 401, 403, 404))
        self.assertEqual((nullvault.nv_dir() / pa.STORE).exists(), before)

    def test_bot_deposit_is_not_gated_stays_add_only_and_gets_fyi(self):
        st, _, js, data = self.deposit(body="dep-secret")
        self.assertEqual(st, 201, js)                     # never blocked, no approval
        self.assertNotIn(b"dep-secret", data)             # still never echoes the body
        self.assertEqual(self.pending()["pending"], [])
        st, _, js2, _ = self.req("/api/vault/deposit", "POST", {"id": self.entry["id"], "title": "x", "body": "evil"}, headers=self.bot)
        self.assertEqual(st, 201)
        self.assertNotEqual(js2["id"], self.entry["id"])  # a client id never overwrites (add-only unchanged)
        self.assertEqual(server.load_vault_snippet(self.entry["id"])["body"], SECRET_BODY)
        fyi = [r for r in self.chain() if r["event"] == "deposit_fyi"]
        self.assertEqual([r["item_id"] for r in fyi], [js["id"], js2["id"]])
        self.assertNotIn("dep-secret", (nullvault.nv_dir() / pa.LOG).read_text())
        alerts = " ".join(c.args[0] for c in self.alerts.call_args_list)
        self.assertIn("NullVault FYI: *morc* added", alerts)
        self.assertNotIn("dep-secret", alerts)

    # ---- FCM push
    def test_push_not_configured_is_audited_and_slack_still_sent(self):
        with mock.patch.dict(os.environ, {"NULLVAULT_FCM_PROJECT_ID": "", "NULLVAULT_FCM_SA_FILE": ""}):
            self.read()
        ev = [r for r in self.chain() if r["event"].startswith("push")]
        self.assertEqual([(r["event"], r["reason"]) for r in ev], [("push_failed", "not_configured")])
        self.assertIn("asks to *read*", " ".join(c.args[0] for c in self.alerts.call_args_list))

    def register_token(self, tok, signed_by=None):
        extra = {"push_token": {"token": tok}}
        if signed_by:
            extra["signed_by"] = signed_by
        return self.signed_call(self.dev, "/api/vault/phone-approvals/push-token", "push_token", extra=extra)

    def fcm_env(self):
        import tempfile
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        f = os.path.join(d, "sa.json")
        Path(f).write_text(json.dumps({"type": "service_account", "client_email": "fcm@proj-test.iam.gserviceaccount.com",
                                       "private_key": pem, "private_key_id": "kid1", "token_uri": "https://oauth2.googleapis.com/token"}))
        return mock.patch.dict(os.environ, {"NULLVAULT_FCM_PROJECT_ID": "proj-test", "NULLVAULT_FCM_SA_FILE": f}), k

    def test_push_token_registration_is_device_signed(self):
        tok = "fcmTok_" + "A" * 140
        st, js, _, _ = self.register_token(tok)
        self.assertEqual(st, 200, js)
        self.assertIn(self.dev["js"]["device_id"], fcm._load())
        self.assertTrue(self.pending()["push"]["registered"])
        st, *_ = self.req("/api/vault/phone-approvals/push-token", "POST", {"payload": "", "signature": ""}, headers=self.bot)
        self.assertIn(st, (400, 401, 403))
        self.assertNotIn(tok, (nullvault.nv_dir() / pa.LOG).read_text())   # only a token_id is audited
        st, js, _, _ = self.register_token("bad token!")
        self.assertEqual(st, 400)

    def test_push_sends_only_the_request_id_and_drops_stale_tokens(self):
        tok = "fcmTok_" + "B" * 140
        self.register_token(tok)
        env, key = self.fcm_env()
        calls = []

        def fake_http(method, url, body, headers, timeout=10.0):
            calls.append((url, body, headers))
            if "oauth2" in url:
                assertion = body.decode().split("assertion=")[1]
                h, c, sig = assertion.split(".")
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import padding
                import base64 as b
                key.public_key().verify(b.urlsafe_b64decode(sig + "=="), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())
                claims = json.loads(b.urlsafe_b64decode(c + "=="))
                self.assertEqual(claims["scope"], fcm.SCOPE)
                return 200, {"access_token": "ya29.test", "expires_in": 3600}
            return 200, {"name": "projects/proj-test/messages/1"}
        with env, mock.patch.object(fcm, "http", side_effect=fake_http):
            aid = self.read()[2]["approval_id"]
        send = [c for c in calls if "fcm.googleapis.com/v1/projects/proj-test/messages:send" in c[0]]
        self.assertEqual(len(send), 1)
        msg = json.loads(send[0][1])["message"]
        self.assertEqual(msg["data"], {"type": "vault_approval", "id": aid})   # nothing else: no label, bot, value
        self.assertEqual(msg["android"]["priority"], "HIGH")
        self.assertNotIn("Bank", send[0][1].decode())
        self.assertEqual(send[0][2]["Authorization"], "Bearer ya29.test")
        self.assertIn("push_sent", [r["event"] for r in self.chain()])
        # stale token -> dropped, audited, Slack still went out
        e = self.entries(1)[0]
        with env, mock.patch.object(fcm, "http", return_value=(404, {"error": {"status": "NOT_FOUND"}})):
            self.read(vid=e)
        self.assertNotIn(self.dev["js"]["device_id"], fcm._load())
        last = [r for r in self.chain() if r["event"] == "push_failed"][-1]
        self.assertTrue(last["reason"].startswith("http_404"))

    def test_push_failure_never_blocks_the_request(self):
        self.register_token("fcmTok_" + "C" * 140)
        env, _ = self.fcm_env()
        with env, mock.patch.object(fcm, "http", return_value=(0, {"error": "URLError"})):
            st, _, js, _ = self.read()
        self.assertEqual(st, 202, js)
        self.assertEqual([r["reason"] for r in self.chain() if r["event"] == "push_failed"], ["oauth_0"])

if __name__ == "__main__":
    import unittest
    unittest.main()
