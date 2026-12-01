"""DRAFT phone approval (NULLVAULT_PHONE_APPROVAL): every bot vault use/edit needs a fingerprint + device-signed
approval from the phone, bound to the exact operation, one use, fail closed; TOTP and add-only rules unchanged."""
import json
import os
import secrets
import time
from unittest import mock

import nullvault
import nullvault_ext as ext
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

    def test_read_needs_phone_approval_then_totp_then_one_use(self):
        st, _, js, data = self.read()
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
        st, _, js, _ = self.read(aid, code="000000" if totp_code() != "000000" else "111111")
        self.assertEqual(st, 403)                           # TOTP rule unchanged: approval alone is not enough
        self.fresh_codes()
        st, _, js, _ = self.read(aid, code=totp_code())
        self.assertEqual(st, 200, js)
        self.assertEqual(js["item"]["body"], SECRET_BODY)
        self.fresh_codes()
        st, _, js, _ = self.read(aid, code=totp_code())    # one use
        self.assertEqual((st, js["error"]), (403, "approval_used"))
        ev = [r["event"] for r in self.chain()]
        self.assertEqual(ev, ["request", "approve", "use"])
        self.assertTrue(ext.chain_verify(pa.LOG)[0])
        self.assertNotIn(SECRET_BODY, (nullvault.nv_dir() / pa.LOG).read_text())
        alerts = " ".join(c.args[0] for c in self.alerts.call_args_list)
        self.assertIn("asks to *read*", alerts)
        self.assertIn("you approved", alerts)
        self.assertNotIn(SECRET_BODY, alerts)

    def test_approval_cannot_be_moved_to_another_item_value_or_bot(self):
        other = server.save_vault_snippet({"title": "Other", "body": "other-secret", "tags": []})
        _, _, js, _ = self.read()
        aid = js["approval_id"]
        self.decide(self.pending()["pending"][0])
        self.fresh_codes()
        st, _, js, _ = self.read(aid, code=totp_code(), vid=other["id"])
        self.assertEqual((st, js["error"]), (403, "approval_mismatch"))
        st, _, js, _ = self.read(aid, code=totp_code(), headers={"Authorization": f"Bearer {OTHER}"})
        self.assertEqual((st, js["error"]), (403, "approval_mismatch"))
        # deposit approval is bound to the body hash
        _, _, js, _ = self.deposit(body="value-A")
        dep = js["approval_id"]
        self.decide([i for i in self.pending()["pending"] if i["id"] == dep][0])
        st, _, js, _ = self.deposit(dep, body="value-B")
        self.assertEqual((st, js["error"]), (403, "approval_mismatch"))
        st, _, js, _ = self.deposit(dep, body="value-A")
        self.assertEqual(st, 201, js)
        self.assertIn("mismatch", [r["event"] for r in self.chain()])

    def test_deny_and_expiry_fail_closed(self):
        _, _, js, _ = self.read()
        aid = js["approval_id"]
        st, js, _, _ = self.decide(self.pending()["pending"][0], "deny")
        self.assertEqual(st, 200, js)
        self.fresh_codes()
        st, _, js, data = self.read(aid, code=totp_code())
        self.assertEqual((st, js["error"]), (403, "phone_denied"))
        self.assertNotIn(SECRET_BODY.encode(), data)
        _, _, js, _ = self.deposit()
        aid2 = js["approval_id"]
        real = time.time
        with mock.patch.object(pa, "_now", lambda: real() + pa.TTL_S + 1):
            st, _, js, _ = self.deposit(aid2)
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
        for i in range(pa.MAX_PENDING_PER_REQUESTER - 1):
            self.assertEqual(self.deposit(body=f"v{i}")[0], 202)
        st, _, js, _ = self.deposit(body="one-too-many")
        self.assertEqual((st, js["error"]), (429, "rate_limited"))

    def test_three_denials_lock_the_requester(self):
        for i in range(pa.DENY_LOCK[0]):
            _, _, js, _ = self.deposit(body=f"d{i}")
            self.decide([x for x in self.pending()["pending"] if x["id"] == js["approval_id"]][0], "deny")
        st, _, js, _ = self.deposit(body="again")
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

    def test_add_only_rule_unchanged(self):
        _, _, js, _ = self.deposit(body="dep")
        self.decide(self.pending()["pending"][0])
        st, _, js, _ = self.deposit(js["approval_id"], body="dep")
        self.assertEqual(st, 201, js)
        self.assertNotIn("body", js)                      # still never echoes the body


if __name__ == "__main__":
    import unittest
    unittest.main()
