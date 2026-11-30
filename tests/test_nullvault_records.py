"""NullVault 0.9.0 (John via Morc 2026-11-29: "Add all and custom record types"; every type has Notes).

The server never sees record fields: it only accepts any record type id as import metadata, validates documents the
submit CLI seals, and stores the same opaque E2E entries as before. These tests cover: record type ids on the submit
route (and the 0.8.0 words), validate_doc rules, the stdin CLI (values never printed or written), a typed import with
Notes through approve -> add-only E2E entry -> ack, typed entries syncing/backing up byte-for-byte, and the shared v2
vector the app opens (BotImportRecordsTest.kt)."""
import io
import json
import os
import secrets
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import nullvault
import nullvault_e2e as e2e
import nullvault_import as imp
import server
from tests.test_nullvault_e2e import E2EBase, seal as e2e_seal
from tests.test_nullvault_import import LEAK, ImportBase, VEC_ESK, VEC_N, VEC_SK, raw_pub

NOTES_LEAK = "NOTES-MUST-NOT-LEAK-" + secrets.token_hex(6)

# Shared with the app (BotImportRecordsTest.kt): a v2 Remote desktop record with Notes.
VEC2_IID = "fedcba9876543210fedcba9876543210"
VEC2_PT = ('{"extra":[{"kind":"text","label":"Viewer","value":"UltraVNC"}],"fields":{"host":"100.113.198.24","network":"Tailscale",'
           '"password":"test-vector-not-a-secret","port":"5900","protocol":"VNC","username":"Administrator"},'
           '"notes":"Line 1\\nLine 2: Tailscale only","tags":["vps"],"title":"nullwin1 VNC (vector)","type":"nv.remote_desktop","v":2}')
VEC2_C = ("r68pILW14v2jgfn2xVJqJgQk/csanVrn4LB84Vo0BLkP7vfRKUqpgfuPysRNnJSWGTExDA7/LhvttaCUR4koWq+Q++e7dc4B0khyec2JVEJuOFDSLf/XHFFmaEUSy+nXjGrT"
          "Dai9LeNgQOzTl25e7YJLekz7Idnv+MwARrifQqha1S/aDN7rz4Hy5pr4BhiDjntUpZJDt/Q3P8x1+C8DFXwP9zXXCFe9dF5Ne/cqq7QgxG4/zgix0llEuQu+7IjbD/6JyJx1zJ3sVTam"
          "LeCGDzcYPD8Jsf/zU4y+Ry4QC1cD1Xlm6hLn0wZYo7S/tlbLzm35vxDMLd3U37ktizZTRmJlxMQfohznT981MJFibqnYwqAyuyo8CuEu7OVoNGfm/zqehACLZgbsOaBj+PziRQnjbEDj"
          "Mu0wD18BmsdwhXF8lD4x1UhBWk41UqJCRIUU+QJD6L9OMjQfyVCASUyIRk8=")


def server_doc(password=LEAK, notes=NOTES_LEAK):
    return {"v": 2, "type": "nv.server", "title": "InterServer Windows VPS (nullwin1)",
            "fields": {"hostname": "nullwin1", "ip": ["216.158.0.10"], "provider": "InterServer", "os": "Windows",
                       "vpn_addr": "100.113.198.24", "user": "Administrator", "password": password, "ssh_port": "22",
                       "panel_url": "https://my.interserver.net"},
            "notes": notes, "tags": ["vps"]}


def vnc_custom_doc():
    return {"v": 2, "type": "c.vnc_box", "title": "VNC box", "fields": {"host": "100.113.198.24", "vnc_pw": LEAK},
            "notes": NOTES_LEAK,
            "template": {"id": "c.vnc_box", "version": 1, "label": "VNC box", "sections": [
                {"id": "conn", "label": "Connection", "fields": [{"id": "host", "label": "Host", "kind": "text"},
                                                                 {"id": "vnc_pw", "label": "VNC password", "kind": "concealed"}]}]}}


class RecordTypeTests(ImportBase):
    def submit_doc_raw(self, doc, iid=None):
        iid = iid or secrets.token_hex(16)
        did = self.dev["js"]["device_id"]
        pt = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        sealed = {did: imp.seal(raw_pub(self.phone_sk), pt, iid, "forge", did)}
        body = {"import_id": iid, "title": doc["title"], "type": doc["type"], "sealed": sealed}
        st, _, js, _ = self.req("/api/vault/import/submit", "POST", body, headers=self.H(self.tok))
        return st, js, iid

    def test_submit_accepts_record_type_ids_and_old_words(self):
        self.publish()
        for typ in ("nv.server", "nv.remote_desktop", "nv.api_token", "c.vnc_box", "c.a1b2c3d4e5f6", "login", "note", "secret", "key"):
            st, js, _ = self.submit(title="T " + typ, typ=typ)
            self.assertEqual(st, 201, (typ, js))
        for typ in ("server", "nv.", "nv.Server", "x.server", "c.vnc box", "nv.server;rm", "", None, 7, "c." + "a" * 41):
            st, js, _ = self.submit(title="bad", typ=typ)
            self.assertEqual(st, 400, (typ, js))
        types = {i["type"] for i in self.pending()["imports"]}
        self.assertIn("nv.server", types); self.assertIn("c.vnc_box", types)

    def test_validate_doc_rules_and_messages_never_echo_values(self):
        self.assertEqual(imp.validate_doc(server_doc()), ("InterServer Windows VPS (nullwin1)", "nv.server"))
        self.assertEqual(imp.validate_doc(vnc_custom_doc())[1], "c.vnc_box")
        self.assertEqual(imp.validate_doc({"v": 1, "type": "nv.remote_desktop", "title": "t", "fields": {"host": "h", "notes": "n"}})[1], "nv.remote_desktop")
        self.assertEqual(imp.validate_doc({"v": 1, "type": "secret", "title": "t", "fields": {"api_key": "x"}})[1], "secret")
        bad = [
            [], {"v": 3, "type": "nv.server", "title": "t"}, {"v": 2, "type": "server", "title": "t"},
            {"v": 2, "type": "nv.server", "title": ""}, {"v": 2, "type": "nv.server", "title": "x" * 121},
            {"v": 2, "type": "nv.server", "title": "t", "fields": {"Bad Id": LEAK}},
            {"v": 2, "type": "nv.server", "title": "t", "fields": {"password": {"nested": LEAK}}},
            {"v": 2, "type": "nv.server", "title": "t", "fields": {"ip": [LEAK] * 21}},
            {"v": 2, "type": "nv.server", "title": "t", "extra": [{"label": "", "value": LEAK}]},
            {"v": 2, "type": "nv.server", "title": "t", "extra": [{"label": "L", "kind": "rocket", "value": LEAK}]},
            {"v": 2, "type": "nv.server", "title": "t", "notes": [LEAK, LEAK]},
            {"v": 2, "type": "nv.server", "title": "t", "surprise": LEAK},
            {"v": 2, "type": "nv.server", "title": "t", "template": {"id": "nv.server", "label": "x", "sections": []}},
            {**vnc_custom_doc(), "template": {**vnc_custom_doc()["template"], "id": "c.other"}},
            {**vnc_custom_doc(), "template": {"id": "c.vnc_box", "label": "x", "sections": [{"fields": [{"id": "a"}, {"id": "a"}]}]}},
            {"v": 1, "type": "nv.server", "title": "t", "fields": {"a": "b"}, "notes": LEAK},
            {"v": 1, "type": "nv.server", "title": "t", "fields": {f"f{i}": "x" for i in range(51)}},
        ]
        for d in bad:
            with self.assertRaises(ValueError) as cm:
                imp.validate_doc(d)
            self.assertNotIn(LEAK, str(cm.exception))

    def run_cli(self, doc_text, *extra):
        base = f"http://127.0.0.1:{self.httpd.server_port}"
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(doc_text)), mock.patch("sys.stdout", out):
            code = nullvault.main(["import-submit-doc", "--token-file", self.tok["_file"], "--base", base, "--host", "localhost", *extra])
        return code, out.getvalue()

    def test_cli_reads_stdin_seals_with_notes_and_never_prints_values(self):
        code, out = self.run_cli(json.dumps(server_doc()))
        self.assertEqual(code, 1, out)                                        # no published key yet
        self.assertIn("no_verified_import_key", out)
        self.publish()
        code, out = self.run_cli(json.dumps(server_doc()), "--check")       # validate only: nothing sent
        self.assertEqual(code, 0, out); self.assertEqual(self.pending()["imports"], [])
        code, out = self.run_cli(json.dumps(server_doc()))
        self.assertEqual(code, 0, out)
        r = json.loads(out.strip().splitlines()[-1])
        for o in (out,):
            self.assertNotIn(LEAK, o); self.assertNotIn(NOTES_LEAK, o)
        item = self.pending()["imports"][0]
        self.assertEqual((item["type"], item["import_id"]), ("nv.server", r["import_id"]))
        doc = self.phone_open(item)
        self.assertEqual(doc, server_doc())                                    # notes travel sealed, unchanged
        disk = self.everything_on_disk()
        self.assertNotIn(LEAK.encode(), disk); self.assertNotIn(NOTES_LEAK.encode(), disk)
        code, out = self.run_cli("{not json " + LEAK)
        self.assertEqual(code, 2); self.assertNotIn(LEAK, out)
        code, out = self.run_cli(json.dumps({"v": 2, "type": "bogus", "title": "t", "fields": {"password": LEAK}}))
        self.assertEqual(code, 2); self.assertNotIn(LEAK, out); self.assertIn("invalid_document", out)
        # the Slack alert names the type, never values
        self.assertTrue(any("Import needed" in a and "(nv.server)" in a for a in self.alerts))
        self.assertFalse(any(LEAK in a or NOTES_LEAK in a for a in self.alerts))

    def test_custom_template_import_and_typed_entry_round_trip(self):
        self.publish()
        r = imp.submit_doc(vnc_custom_doc(), self.tok["_file"], f"http://127.0.0.1:{self.httpd.server_port}", host="localhost")
        self.assertTrue(r["ok"], r)
        iid = r["import_id"]
        item = next(i for i in self.pending()["imports"] if i["import_id"] == iid)
        self.assertEqual(item["type"], "c.vnc_box")
        self.assertEqual(self.phone_open(item)["notes"], NOTES_LEAK)
        # the phone turns it into a typed body (opaque to the server) and approves: add-only E2E entry, read back exactly
        typed_body = "host: 100.113.198.24\nvnc_pw: " + LEAK + "\nnotes: " + NOTES_LEAK + "\nnv-record: 1 eyJyIjp7fX0"
        vid = secrets.token_hex(6)
        blob = e2e_seal(self.vk, self.kid, "entry", vid, 1, {"title": "VNC box", "tags": ["imported", "import-c.vnc_box"], "body": typed_body})
        st, js, _, _ = self.decide(iid, "approve", {"id": vid, "e2e": blob})
        self.assertEqual(st, 200, js); self.assertEqual(js["e2e"], blob)
        st, js, _, _ = self.ack(iid, vid, e2e.blob_sha(blob))
        self.assertEqual(st, 200, js)
        cur = e2e._raw(vid)
        self.assertTrue(cur["add_only"]); self.assertEqual(cur["e2e"], blob)
        disk = self.everything_on_disk()
        self.assertNotIn(LEAK.encode(), disk); self.assertNotIn(NOTES_LEAK.encode(), disk)

    def test_v2_vector_matches_app(self):
        sk = X25519PrivateKey.from_private_bytes(VEC_SK)
        b = imp.seal(raw_pub(sk), VEC2_PT.encode(), VEC2_IID, "forge", "dev_0123456789abcdef", esk=VEC_ESK, nonce=VEC_N)
        self.assertEqual(b["c"], VEC2_C)
        doc = json.loads(VEC2_PT)
        self.assertEqual(imp.validate_doc(doc), ("nullwin1 VNC (vector)", "nv.remote_desktop"))
        self.assertEqual(doc["notes"], "Line 1\nLine 2: Tailscale only")


# A typed body exactly as the app writes it (core/Records.kt): readable lines, Notes block, then the record line.
TYPED_BODY = ("hostname: nullwin1\nuser: Administrator\npassword: " + LEAK + "\nssh_port: 22\nnotes: |\n  " + NOTES_LEAK +
              "\n  second line: with colon\n  \nnv-record: 1 eyJyIjp7InR5cGUiOiJudi5zZXJ2ZXIifSwiaCI6IjAwIn0")


class TypedEntrySyncTests(ImportBase):
    """Typed records are ordinary entries to the server: legacy and E2E sync carry them byte-for-byte."""

    def test_e2e_create_update_sync_keep_typed_blob_exactly(self):
        iid = secrets.token_hex(6)
        b1 = e2e_seal(self.vk, self.kid, "entry", iid, 1, {"title": "Server", "tags": ["vps"], "body": TYPED_BODY})
        st, js, _, _ = self.w("create", rec={"id": iid, "e2e": b1})
        self.assertEqual(st, 200, js)
        b2 = e2e_seal(self.vk, self.kid, "entry", iid, 2, {"title": "Server", "tags": ["vps"], "body": TYPED_BODY.replace("22", "2222")})
        st, js, _, _ = self.w("update", rec={"id": iid, "e2e": b2})
        self.assertEqual(st, 200, js)
        row = next(x for x in self.sync11()[1]["entries"] if x["id"] == iid)
        self.assertEqual(row["e2e"], b2)
        self.assertEqual(e2e._raw(iid)["e2e"], b2)                 # what a data/ backup holds: the same opaque blob
        self.assertNotIn(LEAK, self.disk()); self.assertNotIn(NOTES_LEAK, self.disk())


class LegacyTypedEntryTests(E2EBase):
    def test_legacy_body_round_trips_then_migrates_to_e2e_unchanged(self):
        saved = server.save_vault_snippet({"title": "Server", "tags": ["vps"], "body": TYPED_BODY})   # web/bot legacy create
        iid = saved["id"]
        self.assertEqual(server.load_vault_snippet(iid)["body"], TYPED_BODY)
        st, js, _, _ = self.sync11()
        self.assertEqual(next(x for x in js["entries"] if x["id"] == iid)["body"], TYPED_BODY)    # legacy sync: exact
        hd = self.init()
        self.vk = secrets.token_bytes(32)
        blob = e2e_seal(self.vk, hd["vk_id"], "entry", iid, 1, {"title": "Server", "tags": ["vps"], "body": TYPED_BODY})
        st, js, _, _ = self.w("migrate", rec={"id": iid, "e2e": blob})
        self.assertEqual(st, 200, js)
        st, js, _, _ = self.w("migrate_confirm", rec={"id": iid, "sha256": e2e.blob_sha(blob)})
        self.assertEqual(st, 200, js)
        st, js, _, _ = self.sync11()
        self.assertEqual(next(x for x in js["entries"] if x["id"] == iid)["e2e"], blob)
        self.assertNotIn(LEAK, self.disk())
