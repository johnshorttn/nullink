"""NullVault 0.18.0 NVT-02 grant relay: pairing, cap, revoke, sealed-box size, burn-after-read,
expiry sweep, K_dev and nvgt_ auth rejection, feature-flag OFF, and opaque ntfy wake."""
import base64
import json
import os
import secrets
import time
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import nullvault
import nullvault_grants as grants
import nullvault_import as imp
import server
from tests.test_nullvault import NullVaultBase

b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
LEAK = "GRANT-SECRET-MUST-NOT-LEAK-" + secrets.token_hex(6)
SNAP = "SNAPSHOT-BYTES-MUST-NOT-LEAK-" + secrets.token_hex(4)


def raw_pub_x(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_priv_x(sk):
    return sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def ed_pub(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class GrantBase(NullVaultBase):
    def setUp(self):
        os.environ["NULLVAULT_GRANT_SWEEP"] = "0"
        os.environ["NULLVAULT_GRANTS"] = "1"
        os.environ["NULLVAULT_IMPORT_SWEEP"] = "0"
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in
                                 ("NULLVAULT_GRANT_SWEEP", "NULLVAULT_GRANTS", "NULLVAULT_IMPORT_SWEEP",
                                  "NULLVAULT_GRANT_NTFY_URL", "NULLVAULT_GRANT_NTFY_TOPIC",
                                  "NULLVAULT_GRANT_NTFY_TOKEN")])
        super().setUp()
        grants.bind(nullvault, server)
        grants.limits.clear()
        grants._sweeper["started"] = True  # tests call purge() directly
        self.dev = self.register()
        self.phone_sk = X25519PrivateKey.generate()
        self.publish_import_key()

    def publish_import_key(self, dev=None, sk=None):
        pub = raw_pub_x(sk or self.phone_sk)
        ik = {"v": 1, "alg": "X25519", "pub": b64(pub), "kid": grants.kid_of(pub)}
        st, js, _, _ = self.signed_call(dev or self.dev, "/api/vault/import/key", "import_key",
                                        extra={"import_key": ik})
        self.assertEqual(st, 200, js)
        return ik

    def new_target(self, kind="browser", label="Chrome", host="nullwin1"):
        x = X25519PrivateKey.generate()
        sig = Ed25519PrivateKey.generate()
        pub = raw_pub_x(x)
        return {"kind": kind, "x": x, "sig": sig, "pub": pub, "kid": grants.kid_of(pub),
                "label": label, "host": host, "sig_pub": b64(ed_pub(sig))}

    def pair(self, tgt=None, dev=None, **over):
        tgt = tgt or self.new_target()
        gt = {"target_kind": tgt["kind"], "target_pub_x": b64(tgt["pub"]),
              "target_pub_sig": tgt["sig_pub"], "kid": tgt["kid"],
              "label": tgt["label"], "host": tgt["host"], **over}
        st, js, _, _ = self.signed_call(dev or self.dev, "/api/vault/grant/target/pair", "target_pair",
                                        extra={"grant_target": gt})
        return st, js, tgt

    def claim(self, tgt, kid=None):
        kid = kid or tgt["kid"]
        raw = json.dumps({"purpose": "target_claim", "kid": kid, "ts": int(time.time())},
                         separators=(",", ":")).encode()
        body = {"kid": kid, "payload": b64(raw), "signature": b64(tgt["sig"].sign(raw))}
        return self.req("/api/vault/grant/target/claim", "POST", body)

    def pair_and_claim(self, **kw):
        st, js, tgt = self.pair(**kw)
        self.assertEqual(st, 200, js)
        st2, _, js2, _ = self.claim(tgt)
        self.assertEqual(st2, 200, js2)
        tgt["target_id"] = js["target_id"]
        tgt["token"] = js2["target_token"]
        tgt["import"] = js2["import_key"]
        return tgt

    def bearer_t(self, tgt):
        return {"Authorization": "Bearer " + tgt["token"]}

    def ctx_plain(self, secret=LEAK):
        return json.dumps({"question": "Sign in", "snapshot": {"mime": "image/png", "b64": b64(SNAP.encode())},
                           "context": {"origin": "https://accounts.example.com"},
                           "requested_by": secret, "captured_at": 1},
                          separators=(",", ":")).encode()

    def post_request(self, tgt, rid=None, kind="credential", ttl=120, plain=None, bad_sig=False, **over):
        rid = rid or ("r_" + secrets.token_hex(8))
        phone_pub = raw_pub_x(self.phone_sk)
        did = self.dev["js"]["device_id"]
        pt = plain if plain is not None else self.ctx_plain()
        sealed = grants.seal_to(phone_pub, pt, grants.CTX_INFO,
                                grants.ctx_aad(rid, tgt["target_id"], did, grants.kid_of(phone_pub)))
        raw = json.dumps({"request_id": rid, "kind": kind, "context_hash": "ab" * 32,
                          "ts": int(time.time())}, separators=(",", ":")).encode()
        sig = tgt["sig"].sign(raw if not bad_sig else raw + b"x")
        body = {"request_id": rid, "kind": kind, "context_hash": "ab" * 32,
                "ctx_sealed": sealed, "payload": b64(raw), "signature": b64(sig), "ttl": ttl, **over}
        st, _, js, _ = self.req("/api/vault/grant/request", "POST", body, headers=self.bearer_t(tgt))
        return st, js, rid, sealed, pt

    def put_grant(self, tgt, rid, kind="credential", secret=LEAK):
        gid = "g_" + secrets.token_hex(8)
        did = self.dev["js"]["device_id"]
        now = int(time.time())
        plain = json.dumps({"v": 1, "grant_id": gid, "request_id": rid, "password": secret}).encode()
        sealed = grants.seal_to(tgt["pub"], plain, grants.GRANT_INFO,
                                grants.grant_aad(gid, tgt["target_id"], did, tgt["kid"], rid, "ab" * 32))
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/put", "grant", extra={"grant": {
            "grant_id": gid, "target_id": tgt["target_id"], "request_id": rid, "kind": kind,
            "context_hash": "ab" * 32, "expires_at": now + 120, "sealed": sealed}})
        return st, js, gid, sealed, plain

    def everything_on_disk(self) -> bytes:
        out = []
        for f in server.DATA.rglob("*"):
            if f.is_file():
                out.append(f.read_bytes())
        if server.VAULT_AUDIT_FILE.exists():
            out.append(server.VAULT_AUDIT_FILE.read_bytes())
        return b"\n".join(out)


class FlagOffTests(GrantBase):
    def test_flag_defaults_off(self):
        os.environ.pop("NULLVAULT_GRANTS", None)
        self.assertFalse(grants.enabled())

    def test_every_grant_route_404_when_flag_off(self):
        os.environ["NULLVAULT_GRANTS"] = "0"
        paths = (("/api/vault/grant/target/list", "GET"), ("/api/vault/grant/requests", "GET"),
                 ("/api/vault/grant/results", "GET"), ("/api/vault/grant/target/pair", "POST"),
                 ("/api/vault/grant/put", "POST"), ("/api/vault/grant/deny", "POST"),
                 ("/api/vault/grant/target/claim", "POST"), ("/api/vault/grant/request", "POST"),
                 ("/api/vault/grant/poll/r_0123456789abcdef", "GET"),
                 ("/api/vault/grant/request/r_0123456789abcdef", "GET"),
                 ("/api/vault/grant/target/nvt-0123456789abcdef/revoke", "POST"),
                 ("/api/vault/grant/results/res_0123456789abcdef/ack", "POST"))
        for path, method in paths:
            st, _, js, _ = self.req(path, method, {} if method == "POST" else None,
                                    headers=self.bearer(self.dev))
            self.assertEqual((st, js.get("error")), (404, "not_found"), path)
        self.assertFalse(grants.targets_file().exists())


class PairingTests(GrantBase):
    def test_pair_list_claim_and_token_hash_only(self):
        st, js, tgt = self.pair()
        self.assertEqual(st, 200, js)
        self.assertTrue(js["target_id"].startswith("nvt-"))
        self.assertEqual(len(js["target_id"]), 20)
        st, _, listed, _ = self.req("/api/vault/grant/target/list", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, listed)
        self.assertEqual(listed["cap"], 15)
        self.assertEqual(listed["targets"][0]["target_id"], js["target_id"])
        self.assertEqual(listed["targets"][0]["kind"], "browser")
        self.assertNotIn("token_sha256", listed["targets"][0])
        st, _, claimed, _ = self.claim(tgt)
        self.assertEqual(st, 200, claimed)
        self.assertTrue(claimed["target_token"].startswith("nvgt_"))
        disk = grants.targets_file().read_text()
        self.assertNotIn(claimed["target_token"], disk)
        rec = json.loads(disk)["targets"][js["target_id"]]
        self.assertEqual(rec["token_sha256"], __import__("hashlib").sha256(claimed["target_token"].encode()).hexdigest())
        self.assertNotIn("nvgt_", disk)
        st, _, again, _ = self.claim(tgt)
        self.assertEqual((st, again.get("error")), (409, "already_claimed"))

    def test_cap_of_fifteen_active_targets(self):
        for i in range(15):
            st, js, _ = self.pair(tgt=self.new_target(label=f"T{i}"))
            self.assertEqual(st, 200, js)
        st, js, _ = self.pair(tgt=self.new_target(label="T15"))
        self.assertEqual((st, js.get("error"), js.get("cap")), (409, "target_cap", 15))

    def test_revoke_drops_queue_and_invalidates_token(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        st, js, _, _ = self.signed_call(self.dev, f"/api/vault/grant/target/{tgt['target_id']}/revoke",
                                        "target_revoke", extra={"grant_revoke": {"target_id": tgt["target_id"]}})
        self.assertEqual(st, 200, js)
        st, _, listed, _ = self.req("/api/vault/grant/requests", headers=self.bearer(self.dev))
        self.assertEqual(listed["requests"], [])
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 401)
        self.assertFalse(grants._blob_path(rid).exists())

    def test_phone_revoke_clears_targets(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        self.fresh_codes()
        st, _, js, _ = self.revoke(self.dev["js"]["device_id"])
        self.assertEqual(st, 200, js)
        rec = json.loads(grants.targets_file().read_text())["targets"][tgt["target_id"]]
        self.assertEqual(rec["status"], "revoked")
        self.assertIsNone(rec["token_sha256"])
        self.assertFalse(grants._blob_path(rid).exists())
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertIn(st, (401, 403))


class RelayTests(GrantBase):
    def test_request_list_fetch_put_poll_burn_and_no_leak(self):
        tgt = self.pair_and_claim()
        st, js, rid, sealed, pt = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        st, _, listed, _ = self.req("/api/vault/grant/requests", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, listed)
        item = listed["requests"][0]
        self.assertEqual(item["request_id"], rid)
        self.assertEqual(item["ctx_sealed"]["kid"], sealed["kid"])
        opened = grants.open_from(raw_priv_x(self.phone_sk), item["ctx_sealed"], grants.CTX_INFO,
                                  grants.ctx_aad(rid, tgt["target_id"], self.dev["js"]["device_id"], sealed["kid"]))
        self.assertEqual(opened, pt)
        st, _, one, _ = self.req(f"/api/vault/grant/request/{rid}", headers=self.bearer(self.dev))
        self.assertEqual(st, 200, one)
        self.assertEqual(one["request_id"], rid)
        st, put, gid, gsealed, gplain = self.put_grant(tgt, rid)
        self.assertEqual(st, 200, put)
        self.assertEqual(put["grant_id"], gid)
        st, _, pending, _ = self.req("/api/vault/grant/requests", headers=self.bearer(self.dev))
        self.assertEqual(pending["requests"], [])
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 200, poll)
        self.assertEqual(poll["status"], "granted")
        self.assertEqual(poll["max_uses"], 1)
        back = grants.open_from(raw_priv_x(tgt["x"]), poll["sealed"], grants.GRANT_INFO,
                                grants.grant_aad(gid, tgt["target_id"], self.dev["js"]["device_id"],
                                                 tgt["kid"], rid, "ab" * 32))
        self.assertEqual(back, gplain)
        st, _, again, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 404)
        self.assertFalse(grants._blob_path(gid).exists())
        disk = self.everything_on_disk()
        self.assertNotIn(LEAK.encode(), disk)
        self.assertNotIn(SNAP.encode(), disk)
        self.assertNotIn(tgt["token"].encode(), disk)
        audit = server.VAULT_AUDIT_FILE.read_text() if server.VAULT_AUDIT_FILE.exists() else ""
        self.assertNotIn(LEAK, audit)
        self.assertNotIn(SNAP, audit)
        self.assertIn("grant_request", audit)
        self.assertIn("grant_fetch", audit)

    def test_deny_deletes_context(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        st, deny, _, _ = self.signed_call(self.dev, "/api/vault/grant/deny", "grant_deny",
                                          extra={"grant_deny": {"request_id": rid}})
        self.assertEqual(st, 200, deny)
        self.assertFalse(grants._blob_path(rid).exists())
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual((st, poll.get("status")), (200, "denied"))

    def test_result_and_ack_burn(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        phone_pub = raw_pub_x(self.phone_sk)
        sealed = grants.seal_to(phone_pub, self.ctx_plain("result-secret"), grants.CTX_INFO,
                                grants.ctx_aad(rid, tgt["target_id"], self.dev["js"]["device_id"],
                                               grants.kid_of(phone_pub)))
        st, _, res, _ = self.req("/api/vault/grant/result", "POST",
                                 {"request_id": rid, "outcome": "filled", "sealed": sealed},
                                 headers=self.bearer_t(tgt))
        self.assertEqual(st, 201, res)
        st, _, listed, _ = self.req("/api/vault/grant/results", headers=self.bearer(self.dev))
        self.assertEqual(listed["results"][0]["outcome"], "filled")
        resid = listed["results"][0]["result_id"]
        st, _, ack, _ = self.req(f"/api/vault/grant/results/{resid}/ack", "POST", {},
                                 headers=self.bearer(self.dev))
        self.assertEqual(st, 200, ack)
        self.assertFalse(grants._blob_path(resid).exists())
        st, _, listed, _ = self.req("/api/vault/grant/results", headers=self.bearer(self.dev))
        self.assertEqual(listed["results"], [])

    def test_expiry_sweep(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt, ttl=120)
        self.assertEqual(st, 201, js)
        ix = json.loads(grants.index_file().read_text())
        ix["requests"][rid]["expires_at"] = int(time.time()) - 1
        server._atomic_write_json(grants.index_file(), ix)
        self.assertGreaterEqual(grants.purge(), 1)
        self.assertFalse(grants._blob_path(rid).exists())
        st, _, listed, _ = self.req("/api/vault/grant/requests", headers=self.bearer(self.dev))
        self.assertEqual(listed["requests"], [])
        st, _, one, _ = self.req(f"/api/vault/grant/request/{rid}", headers=self.bearer(self.dev))
        self.assertEqual(st, 404)

    def test_sealed_box_size_limit(self):
        tgt = self.pair_and_claim()
        phone_pub = raw_pub_x(self.phone_sk)
        rid = "r_" + secrets.token_hex(8)
        huge = {"v": 1, "alg": grants.ALG, "kid": grants.kid_of(phone_pub),
                "epk": b64(b"\x01" * 32), "n": b64(b"\x02" * 12),
                "c": b64(b"\x03" * (grants.MAX_CTX_CT + 1))}
        raw = json.dumps({"request_id": rid, "ts": int(time.time())}).encode()
        body = {"request_id": rid, "kind": "credential", "context_hash": "ab" * 32,
                "ctx_sealed": huge, "payload": b64(raw), "signature": b64(tgt["sig"].sign(raw)), "ttl": 120}
        st, _, js, _ = self.req("/api/vault/grant/request", "POST", body, headers=self.bearer_t(tgt))
        self.assertEqual((st, js.get("error")), (400, "bad_blob"))
        # A blob just under the ciphertext cap is accepted (shape only; bytes are opaque to the relay).
        ok = dict(huge, c=b64(b"\x03" * 64))
        body["ctx_sealed"] = ok
        st, _, js, _ = self.req("/api/vault/grant/request", "POST", body, headers=self.bearer_t(tgt))
        self.assertEqual(st, 201, js)

    def test_ttl_over_max_refused(self):
        tgt = self.pair_and_claim()
        st, js, _, _, _ = self.post_request(tgt, ttl=181)
        self.assertEqual((st, js.get("error")), (400, "bad_request"))


class AuthTests(GrantBase):
    def test_kdev_required_for_pair_put_deny_revoke(self):
        tgt = self.new_target()
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/target/pair", "target_pair",
                                        extra={"grant_target": {
                                            "target_kind": "browser", "target_pub_x": b64(tgt["pub"]),
                                            "target_pub_sig": tgt["sig_pub"], "kid": tgt["kid"],
                                            "label": "Chrome"}},
                                        sign_key=__import__("cryptography.hazmat.primitives.asymmetric.ec",
                                                            fromlist=["SECP256R1"]).generate_private_key(
                                            __import__("cryptography.hazmat.primitives.asymmetric.ec",
                                                       fromlist=["SECP256R1"]).SECP256R1()))
        self.assertEqual(st, 403)
        self.assertIn(js.get("error"), ("bad_signature",))

    def test_nvgt_required_and_wrong_token_rejected(self):
        tgt = self.pair_and_claim()
        st, _, js, _ = self.req("/api/vault/grant/request", "POST", {"kind": "credential"})
        self.assertEqual(st, 401)
        st, _, js, _ = self.req("/api/vault/grant/request", "POST", {"kind": "credential"},
                                headers={"Authorization": "Bearer nvgt_" + "a" * 43})
        self.assertEqual(st, 401)
        st, _, js, _ = self.req("/api/vault/grant/requests", headers=self.bearer_t(tgt))
        self.assertEqual(st, 401)  # target token cannot list phone requests
        st, js, _, _, _ = self.post_request(tgt, bad_sig=True)
        self.assertEqual((st, js.get("error")), (403, "bad_signature"))

    def test_device_token_cannot_poll_grant(self):
        tgt = self.pair_and_claim()
        st, js, rid, _, _ = self.post_request(tgt)
        self.assertEqual(st, 201, js)
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer(self.dev))
        self.assertEqual(st, 401)

    def test_session_key_cannot_sign_grant_purpose(self):
        # Grant purposes are absent from SESSION_PURPOSES; a session-signed pair is refused.
        self.assertNotIn("target_pair", nullvault.SESSION_PURPOSES)
        self.assertNotIn("grant", nullvault.SESSION_PURPOSES)
        self.assertNotIn("grant_deny", nullvault.SESSION_PURPOSES)
        self.assertNotIn("target_revoke", nullvault.SESSION_PURPOSES)


class NtfyTests(GrantBase):
    def test_opaque_wake_only_request_id(self):
        os.environ["NULLVAULT_GRANT_NTFY_URL"] = "https://ntfy.example"
        os.environ["NULLVAULT_GRANT_NTFY_TOPIC"] = "nullvault-grants"
        seen = []

        class FakeResp:
            def read(self, n=-1):
                return b"ok"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=5):
            seen.append({"url": req.full_url, "body": req.data, "headers": dict(req.header_items())})
            return FakeResp()

        tgt = self.pair_and_claim()
        with mock.patch("nullvault_grants.urllib.request.urlopen", side_effect=fake_urlopen):
            st, js, rid, _, _ = self.post_request(tgt)
            self.assertEqual(st, 201, js)
            for _ in range(50):
                if seen:
                    break
                time.sleep(0.05)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["url"], "https://ntfy.example/nullvault-grants")
        self.assertEqual(seen[0]["body"], rid.encode())
        blob = seen[0]["url"] + " " + seen[0]["body"].decode() + " " + json.dumps(seen[0]["headers"])
        self.assertNotIn(LEAK, blob)
        self.assertNotIn(SNAP, blob)
        self.assertNotIn("accounts.example", blob)
        self.assertNotIn("password", blob.lower())

    def test_ntfy_off_by_default_sends_nothing(self):
        os.environ.pop("NULLVAULT_GRANT_NTFY_URL", None)
        os.environ.pop("NULLVAULT_GRANT_NTFY_TOPIC", None)
        tgt = self.pair_and_claim()
        with mock.patch("nullvault_grants.urllib.request.urlopen") as u:
            st, js, _, _, _ = self.post_request(tgt)
            self.assertEqual(st, 201, js)
            time.sleep(0.1)
            u.assert_not_called()

    def test_http_ntfy_url_is_ignored(self):
        os.environ["NULLVAULT_GRANT_NTFY_URL"] = "http://ntfy.example"
        os.environ["NULLVAULT_GRANT_NTFY_TOPIC"] = "nullvault-grants"
        self.assertIsNone(grants._ntfy_config())


class GrantsV2Tests(GrantBase):
    def post_held_request(self, tgt, *, hold=True, tag="", task_id="", task_name="",
                          actor="", bind_task=False, kind="credential"):
        over = {"hold": hold, "ttl": 0 if hold else 120}
        if tag:
            over["tag"] = tag
        if task_id:
            over["task_id"] = task_id
        if task_name:
            over["task_name"] = task_name
        if actor:
            over["actor"] = actor
        if bind_task:
            over["bind_task"] = True
        st, js, rid, _, _ = self.post_request(tgt, kind=kind, **over)
        return st, js, rid

    def test_held_request_survives_purge_and_can_be_approved_later(self):
        tgt = self.pair_and_claim()
        st, js, rid = self.post_held_request(tgt, hold=True, tag="dnaworker",
                                             task_id="task-keystyle-01",
                                             task_name="Keystyle Sync", actor="dnaworker",
                                             bind_task=True)
        self.assertEqual(st, 201, js)
        self.assertTrue(js.get("hold"))
        self.assertEqual(js.get("expires_at"), 0)

        # Simulate time passing well beyond 120s DEFAULT_TTL (e.g. +24 hours)
        self.assertEqual(grants.purge(now=time.time() + 86400), 0)
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 200)
        self.assertEqual(poll.get("status"), "pending")
        self.assertTrue(poll.get("hold"))
        self.assertEqual(poll.get("expires_at"), 0)

        # Phone sees the queued request with v2 metadata
        st, _, lst, _ = self.req("/api/vault/grant/requests", headers=self.bearer(self.dev))
        self.assertEqual(st, 200)
        item = next(x for x in lst["requests"] if x["request_id"] == rid)
        self.assertTrue(item["hold"])
        self.assertEqual(item["tag"], "dnaworker")
        self.assertEqual(item["task_id"], "task-keystyle-01")
        self.assertEqual(item["task_name"], "Keystyle Sync")
        self.assertEqual(item["actor"], "dnaworker")
        self.assertTrue(item["bind_task"])

        # Phone approves later -> grant gets normal short burn-after-read TTL and target fetches it
        st, js, gid, _, _ = self.put_grant(tgt, rid)
        self.assertEqual(st, 200, js)
        st, _, fetched, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 200)
        self.assertEqual(fetched["status"], "granted")
        self.assertEqual(fetched["grant_id"], gid)

    def test_held_request_cancel_and_safe_cleanup(self):
        tgt = self.pair_and_claim()
        st, js, rid = self.post_held_request(tgt, hold=True, tag="dnaworker")
        self.assertEqual(st, 201, js)
        self.assertTrue(grants._blob_path(rid).exists())

        st, _, cjs, _ = self.req(f"/api/vault/grant/request/{rid}/cancel", "POST", {},
                                 headers=self.bearer_t(tgt))
        self.assertEqual(st, 200, cjs)
        self.assertEqual(cjs.get("status"), "canceled")
        self.assertFalse(grants._blob_path(rid).exists())

        # Poll returns canceled; second cancel returns 409
        st, _, poll, _ = self.req(f"/api/vault/grant/poll/{rid}", headers=self.bearer_t(tgt))
        self.assertEqual((st, poll.get("status")), (200, "canceled"))
        st, _, c2, _ = self.req(f"/api/vault/grant/request/{rid}/cancel", "POST", {},
                                headers=self.bearer_t(tgt))
        self.assertEqual(st, 409)

        # Safe cleanup after HISTORY_SEC
        grants.purge(now=time.time() + grants.HISTORY_SEC + 10)
        ix = json.loads(grants.index_file().read_text())
        self.assertNotIn(rid, ix["requests"])

    def test_policy_set_query_and_auto_put_enforcement(self):
        self.assertNotIn("grant_policy", nullvault.SESSION_PURPOSES)
        self.assertIn("grant_auto", nullvault.SESSION_PURPOSES)
        tgt = self.pair_and_claim()

        # Set always_ask policy first
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/policy", "grant_policy", extra={
            "grant_policy": {
                "task_id": "task-keystyle-01",
                "task_name": "Keystyle Sync",
                "entry_id": "entry_abc123",
                "tag": "dnaworker",
                "actor": "dnaworker",
                "target_id": tgt["target_id"],
                "policy": "always_ask",
            }
        })
        self.assertEqual(st, 200, js)
        self.assertEqual(js["policy"]["policy"], "always_ask")

        # Target can read policy without leaking secrets
        st, _, pjs, _ = self.req("/api/vault/grant/policy/task-keystyle-01",
                                 headers=self.bearer_t(tgt))
        self.assertEqual(st, 200, pjs)
        self.assertEqual(pjs["policy"], "always_ask")
        self.assertEqual(pjs["entry_id"], "entry_abc123")
        self.assertEqual(pjs["tag"], "dnaworker")
        self.assertNotIn(LEAK, json.dumps(pjs))

        # auto-put MUST be rejected while policy is always_ask
        st, _, rid1 = self.post_held_request(tgt, hold=True, tag="dnaworker",
                                             task_id="task-keystyle-01", task_name="Keystyle Sync",
                                             actor="dnaworker")
        self.assertEqual(st, 201)
        now = int(time.time())
        gid1 = grants._new_id("g_")
        did = self.dev["js"]["device_id"]
        sealed1 = grants.seal_to(tgt["pub"], b'{"v":1}', grants.GRANT_INFO,
                                 grants.grant_aad(gid1, tgt["target_id"], did, tgt["kid"], rid1, "ab" * 32))
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/auto-put", "grant_auto", extra={
            "grant": {"grant_id": gid1, "target_id": tgt["target_id"], "request_id": rid1,
                      "kind": "credential", "context_hash": "ab" * 32, "expires_at": now + 120,
                      "task_id": "task-keystyle-01", "sealed": sealed1}
        })
        self.assertEqual(st, 403, js)
        self.assertEqual(js.get("error"), "policy_not_approve_always")

        # Flip policy to approve_always
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/policy", "grant_policy", extra={
            "grant_policy": {
                "task_id": "task-keystyle-01",
                "task_name": "Keystyle Sync",
                "entry_id": "entry_abc123",
                "tag": "dnaworker",
                "actor": "dnaworker",
                "target_id": tgt["target_id"],
                "policy": "approve_always",
            }
        })
        self.assertEqual(st, 200, js)
        st, _, plist, _ = self.req("/api/vault/grant/policies", headers=self.bearer_t(tgt))
        self.assertEqual(st, 200)
        self.assertEqual(len(plist["policies"]), 1)
        self.assertEqual(plist["policies"][0]["policy"], "approve_always")

        # Now auto-put succeeds and poll returns auto_allowed=True
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/auto-put", "grant_auto", extra={
            "grant": {"grant_id": gid1, "target_id": tgt["target_id"], "request_id": rid1,
                      "kind": "credential", "context_hash": "ab" * 32, "expires_at": now + 120,
                      "task_id": "task-keystyle-01", "sealed": sealed1}
        })
        self.assertEqual(st, 200, js)
        self.assertTrue(js.get("auto_allowed"))
        st, _, fetched, _ = self.req(f"/api/vault/grant/poll/{rid1}", headers=self.bearer_t(tgt))
        self.assertEqual(st, 200)
        self.assertEqual(fetched["status"], "granted")
        self.assertTrue(fetched["auto_allowed"])

        # Delete policy
        st, js, _, _ = self.signed_call(self.dev, "/api/vault/grant/policy", "grant_policy", extra={
            "grant_policy": {"task_id": "task-keystyle-01", "op": "delete"}
        })
        self.assertEqual(st, 200, js)
        self.assertTrue(js.get("deleted"))
        st, _, _, _ = self.req("/api/vault/grant/policy/task-keystyle-01", headers=self.bearer_t(tgt))
        self.assertEqual(st, 404)
