"""NullAudit core: canonical JSON, hash chains + tamper detection, redaction (full messages,
secrets stripped), spool/retry, idempotent ingest, forks/gaps, append-only triggers, roles,
legacy import marking, checkpoints + sinks, OS log parsers."""
import contextlib
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nullaudit import chain
from nullaudit.agent.core import TransportError, trusted_uids
from nullaudit.agent.sources import JsonlTail, SqlitePoll, parse_journal, parse_win_event_xml
from nullaudit.canon import CanonError, canonicalize, is_canonical
from nullaudit.cli import enroll_sql, main as cli_main, verify_store
from nullaudit.collector import checkpoint as cpm
from nullaudit.collector.ingest import IngestError
from nullaudit.event import Roles, normalize
from nullaudit.keys import SigningKey
from nullaudit.legacy.adapters import SPECS, adapt
from nullaudit.legacy.importer import Importer
from nullaudit.redact import Redactor
from tests.nullaudit_helpers import Env

SSHD = {"_UID": "0", "_EXE": "/usr/sbin/sshd", "_TRANSPORT": "syslog"}  # set by journald, not the sender
FAKE_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_SLACK = "xoxb-" + "123456789012-abcdefghijkl"
FAKE_AI = "sk-ant-" + "api03-abcdefghijklmnopqrstuv"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
_PK = "PRIVATE" + " KEY-----"
FAKE_PEM = "-----BEGIN OPENSSH " + _PK + "\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH " + _PK


class CanonTests(unittest.TestCase):
    def test_rfc8785_examples(self):
        self.assertEqual(canonicalize({"b": 1, "a": [True, None, "x"]}), '{"a":[true,null,"x"],"b":1}')
        # control chars use short escapes / lowercase \u00XX, non-ASCII stays literal
        self.assertEqual(canonicalize("\u20ac$\u000f\nA'B\"\\\\\"/"), '"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"')
        # keys sorted by UTF-16 code units (RFC 8785 3.2.3 example subset)
        obj = {"\u20ac": "Euro", "\r": "CR", "\ufb33": "Hebrew", "1": "One", "\U0001f600": "Smiley", "\u0080": "Ctrl", "\u00f6": "o"}
        keys_in_order = [k for k in json.loads(canonicalize(obj))]
        self.assertEqual(keys_in_order, ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"])

    def test_rejects_floats_and_unsafe_ints(self):
        with self.assertRaises(CanonError):
            canonicalize({"x": 1.5})
        with self.assertRaises(CanonError):
            canonicalize(2 ** 60)

    def test_is_canonical(self):
        self.assertTrue(is_canonical('{"a":1,"b":"x"}'))
        self.assertFalse(is_canonical('{"b":"x","a":1}'))
        self.assertFalse(is_canonical('{"a": 1}'))


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.r = Redactor()

    def test_full_message_kept_secrets_stripped(self):
        msg = ("Morc here. Deploy plan for #58 is ready; please review the Firebase steps, then I will "
               f"push with token {FAKE_GH} and the AWS key {FAKE_AWS}. Slack bot {FAKE_SLACK}. "
               f"Call https://admin:hunter2pass@example.com/x?token=abc123secret&page=2 and "
               f"export API_KEY={FAKE_AI} . JWT {FAKE_JWT} Authorization: Bearer abcdefghijklmnop123456 "
               f"mysql -u root -pS3cretPw db ; tool --password Pa55word! end. {FAKE_PEM} The rest stays.")
        core = normalize({"action": "council.message.user", "actor_id": "morc", "identity_source": "unverified",
                          "details": {"text": msg, "role": "user", "session_id": "council"}}, self.r, Roles())
        text = core["details"]["text"]
        for secret in (FAKE_GH, FAKE_AWS, FAKE_SLACK, FAKE_AI, FAKE_JWT, "hunter2pass", "abc123secret",
                       "abcdefghijklmnop123456", "S3cretPw", "Pa55word!", "b3BlbnNzaC1rZXktdjEAAAAA"):
            self.assertNotIn(secret, text, secret)
        for kept in ("Morc here. Deploy plan for #58 is ready; please review the Firebase steps",
                     "and the AWS key", "page=2", "The rest stays.", "mysql -u root"):
            self.assertIn(kept, text, kept)
        self.assertIn("«redacted:github»", text)
        self.assertGreaterEqual(core["redaction"]["count"], 1)
        self.assertIn("redacted", core["tags"])

    def test_secret_keys_dropped_but_other_details_kept_in_full(self):
        long_output = "line\n" * 3000
        core = normalize({"action": "job.finished", "actor_id": "forge", "identity_source": "a2a_token",
                          "details": {"password": "x", "api_key": "y", "token": "z", "payload_b64": "QUJD",
                                      "runenv": {"A": "b"}, "token_id": "tok-1", "prompt": "Build the audit system",
                                      "output": long_output, "custom_field": {"nested": "value"}}}, self.r, Roles())
        d = core["details"]
        for k in ("password", "api_key", "token", "payload_b64", "runenv"):
            self.assertTrue(str(d[k]).startswith("«redacted:dropped-key"), k)
        self.assertEqual(d["token_id"], "tok-1")
        self.assertEqual(d["prompt"], "Build the audit system")
        self.assertEqual(d["custom_field"], {"nested": "value"})
        self.assertGreater(len(d["output"]), 10000)

    def test_hashes_uuids_and_paths_not_redacted(self):
        s = "commit 9c86671e2b8d4f1a9c86671e2b8d4f1a9c86671e path /opt/nullink/data/vault_audit.jsonl id 01a25d43-6b65-7ace-81d2-e938f29cc876"
        out, found = self.r.scan_text(s)
        self.assertEqual(out, s)
        self.assertEqual(found, [])

    def test_fail_closed(self):
        class Boom(Redactor):
            def redact_details(self, *a, **k):
                raise RuntimeError("boom")
        core = normalize({"action": "x.y", "details": {"text": "secret stuff"}}, Boom(), Roles())
        self.assertEqual(core["details"], {})
        self.assertTrue(core["redaction"]["failed"])
        self.assertIn("redaction-failed", core["tags"])

    def test_control_chars_stripped(self):
        core = normalize({"action": "x", "summary": "a\x1b[31mred\x00\nline"}, self.r, Roles())
        self.assertNotIn("\x1b", core["summary"])
        self.assertNotIn("\x00", core["summary"])


class RoleTests(unittest.TestCase):
    def test_john_admin_bots_editors(self):
        r = Roles({"actors": {"morc": {"kind": "editor", "role": "editor"}}, "tokens": {"t1": "jinx"},
                   "uids": {}})
        r.actors["jinx"] = {"kind": "editor", "role": "editor"}
        self.assertEqual(r.resolve({"actor_id": "john", "identity_source": "ui_session"})[1], "admin")
        self.assertEqual(r.resolve({"actor_id": "morc", "identity_source": "a2a_token"})[1], "editor")
        # token decides the actor, not the claim
        a, k, *_rest, tags = r.resolve({"actor_id": "john", "identity_source": "a2a_token", "identity_ref": "t1"})
        self.assertEqual((a, k), ("jinx", "editor"))
        self.assertIn("identity-mismatch", tags)

    def test_admin_claim_without_ui_session_is_not_admin(self):
        a, k, role, src, tags = Roles().resolve({"actor_id": "john", "identity_source": "unverified"})
        self.assertEqual(k, "unknown")
        self.assertIn("identity-unverified-admin", tags)

    def test_socket_peer_claims_need_a_trusted_producer(self):
        r = Roles({"uids": {"1001": "morc"}, "tokens": {"t1": "jinx"},
                   "actors": {n: {"kind": "editor", "role": "editor"} for n in ("morc", "jinx")}})
        for src in ("ui_session", "legacy_inferred"):
            _a, kind, _role, got, tags = r.resolve({"actor_id": "john", "identity_source": src}, peer_uid=1001)
            self.assertEqual((kind, got), ("unknown", "unverified"))
            self.assertIn("identity-untrusted-producer", tags)
            self.assertIn("identity-unverified-admin", tags)
        ev = {"actor_id": "jinx", "identity_source": "a2a_token", "identity_ref": "t1"}
        self.assertEqual(r.resolve(ev, peer_uid=1001)[3], "unverified")
        self.assertEqual(r.resolve(ev, peer_uid=1001, trusted=True)[3], "a2a_token")
        self.assertEqual(r.resolve({"actor_id": "john", "identity_source": "ui_session"}, peer_uid=1001, trusted=True)[1:],
                         ("admin", "administrator", "ui_session", []))

    def test_socket_os_user_comes_from_the_peer_uid(self):
        r = Roles({"uids": {"1001": "morc"}, "actors": {"morc": {"kind": "editor", "role": "editor"}}})
        # the producer's own identity_ref is ignored, and even a trusted producer cannot claim another OS user
        ev = {"actor_id": "john", "identity_source": "os_user", "identity_ref": "0"}
        a, kind, _role, src, tags = r.resolve(ev, peer_uid=1001, trusted=True)
        self.assertEqual((a, kind, src), ("morc", "editor", "os_user"))
        self.assertIn("identity-mismatch", tags)
        with mock.patch("nullaudit.event._os_account", return_value="backup"):
            a, kind, _role, src, tags = r.resolve(ev, peer_uid=77)
            self.assertEqual((a, kind, src), ("john", "unknown", "unverified"))
            self.assertEqual(r.resolve({"identity_source": "os_user"}, peer_uid=77)[0], "backup")
        with mock.patch("nullaudit.event._os_account", return_value="john"):
            self.assertEqual(r.resolve(ev, peer_uid=78)[1], "admin")  # John's own OS account


class SocketIdentityTests(unittest.TestCase):
    def test_kernel_uid_decides_over_the_real_socket(self):
        from nullaudit.agent.socket_server import serve
        from nullaudit.client import submit
        env = Env()
        self.addCleanup(env.close)
        a = env.agent("main-vps")
        path = str(env.dir / "s.sock")
        srv = serve(a, path)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        ev = {"action": "approval.granted", "actor_id": "john", "identity_source": "ui_session"}
        with self.assertLogs("nullaudit.agent", level="WARNING"):
            self.assertTrue(submit(ev, path)["ok"])
        a.trusted_uids = trusted_uids([os.getuid()])
        self.assertTrue(submit(ev, path)["ok"])
        cores = [json.loads(e["canonical"]) for e in a.spool.pending(1)]
        self.assertEqual([(c["actor_kind"], c["identity_source"]) for c in cores],
                         [("unknown", "unverified"), ("admin", "ui_session")])
        self.assertIn("identity-untrusted-producer", cores[0]["tags"])

    def test_trusted_producer_names(self):
        import pwd
        name = pwd.getpwuid(os.getuid()).pw_name
        with self.assertLogs("nullaudit.agent", level="WARNING"):
            self.assertEqual(trusted_uids([name, "4242", "no-such-user-here"]), {os.getuid(), 4242})
        self.assertEqual(trusted_uids(None), frozenset())


class ChainAndIngestTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def _events(self, n, agent=None):
        agent = agent or self.a
        for i in range(n):
            agent.submit({"action": "job.started", "actor_id": "forge", "identity_source": "a2a_token",
                          "job_id": f"J{i}", "summary": f"Forge started job J{i}", "result": "ok"})

    def test_end_to_end_chain_and_host_details(self):
        self._events(5)
        res = self.a.ship_once()
        self.assertEqual(res["shipped"], 5)
        rows = self.env.store.chain_rows()
        self.assertEqual([r["ingest_seq"] for r in rows], [1, 2, 3, 4, 5])
        v = verify_store(self.env.store)
        self.assertTrue(v["ok"], v)
        e = self.env.store.get_event(ingest_seq=1)
        for k in ("hostname", "machine_id", "tailscale_ip", "os", "agent_version", "server_id"):
            self.assertIn(k, e["host"], k)
        self.assertEqual(e["integrity"], "chained")
        tags = {t["tag"] for t in e["tags"]}
        self.assertTrue({"who:forge", "server:main-vps", "job:j0", "kind:editor"} <= tags, tags)

    def test_multiple_servers_each_chain(self):
        b = self.env.agent("nullwin1", os_family="windows")
        self._events(3)
        self._events(2, b)
        self.a.ship_once()
        b.ship_once()
        self._events(1)
        self.a.ship_once()
        v = verify_store(self.env.store)
        self.assertTrue(v["ok"])
        self.assertEqual(set(v["servers"]), {"main-vps", "nullwin1"})
        self.assertEqual(v["central"]["checked"], 6)

    def test_tamper_edit_detected(self):
        self._events(4)
        self.a.ship_once()
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_upd")  # an attacker with file access
        db.execute("UPDATE events SET canonical=replace(canonical,'J2','J9') WHERE ingest_seq=3")
        v = verify_store(self.env.store)
        self.assertFalse(v["ok"])
        self.assertEqual(v["central"]["broken_at"], 3)
        self.assertIn("edited", v["central"]["reason"])

    def test_tamper_delete_detected(self):
        self._events(4)
        self.a.ship_once()
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_del")
        db.execute("DELETE FROM events WHERE ingest_seq=2")
        v = verify_store(self.env.store)
        self.assertFalse(v["ok"])
        self.assertEqual(v["central"]["broken_at"], 2)

    def test_tail_truncation_detected_by_checkpoint(self):
        self._events(4)
        self.a.ship_once()
        key = SigningKey.generate()
        cp = cpm.make_checkpoint(self.env.store, key, "cp-test")
        self.assertTrue(cpm.verify_checkpoint(cp, key.public_bytes))
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_del")
        db.execute("DELETE FROM events WHERE ingest_seq=4")
        v = verify_store(self.env.store, key.public_bytes)
        self.assertTrue(v["central"]["ok"])  # the remaining chain is internally consistent...
        self.assertFalse(v["ok"])            # ...but the signed checkpoint proves the tail is gone
        self.assertTrue(v["checkpoint"]["truncated_since_checkpoint"])

    def test_column_tamper_detected(self):
        self._events(4)
        self.a.ship_once()
        self.assertTrue(verify_store(self.env.store)["columns"]["ok"])
        db = self.env.store.db
        db.execute("DROP TRIGGER events_no_upd")
        for col, value in (("summary", "forged"), ("details", '{"x":1}'), ("result", "failed"), ("actor_kind", "admin"),
                           ("destructive", 1), ("ts_utc", "2020-01-01T00:00:00.000000Z"), ("integrity", "imported"),
                           ("ts_received", "2020-01-01T00:00:00.000000Z"), ("host", "{}"), ("legacy_locator", "x")):
            old = db.execute(f"SELECT {col} FROM events WHERE ingest_seq=3").fetchone()[0]
            db.execute(f"UPDATE events SET {col}=? WHERE ingest_seq=3", (value,))
            v = verify_store(self.env.store)
            self.assertFalse(v["ok"], col)
            self.assertEqual((v["columns"]["broken_at"], v["columns"]["fields"]), (3, [col]))
            self.assertIn(col, v["summary"])
            db.execute(f"UPDATE events SET {col}=? WHERE ingest_seq=3", (old,))
        self.assertTrue(verify_store(self.env.store)["ok"])

    def _cli_verify(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli_main(["verify", "--sqlite", self.env.store.path, *args])
        return code, out.getvalue()

    def test_verify_without_checkpoint_or_key_is_unverified(self):
        self._events(2)
        self.a.ship_once()
        key = SigningKey.generate()
        pub = key.public_bytes.hex()
        code, out = self._cli_verify("--checkpoint-pubkey", pub)
        self.assertEqual(code, 3)
        self.assertIn("unverified: no checkpoint stored", out)
        cpm.make_checkpoint(self.env.store, key, "cp-test")
        self.assertEqual(self._cli_verify()[0], 3)  # a checkpoint, but no trusted key
        self.assertEqual(self._cli_verify("--allow-unverified-checkpoint")[0], 0)
        self.assertEqual(self._cli_verify("--checkpoint-pubkey", pub)[0], 0)
        self.assertEqual(self._cli_verify("--checkpoint-pubkey", SigningKey.generate().public_bytes.hex())[0], 2)

    def test_witness_checkpoint_catches_removed_tail_and_checkpoints(self):
        key = SigningKey.generate()
        args = ["--checkpoint-pubkey", key.public_bytes.hex()]
        self._events(2)
        self.a.ship_once()
        cpm.make_checkpoint(self.env.store, key, "cp-test")
        h2 = self.env.store.central_head()[1]
        self._events(2)
        self.a.ship_once()
        name, data = cpm.checkpoint_file(cpm.make_checkpoint(self.env.store, key, "cp-test"))
        wit = self.env.dir / name
        wit.write_bytes(data)
        args_w = args + ["--witness-checkpoint", str(wit)]
        self.assertEqual(self._cli_verify(*args_w)[0], 0)
        db = self.env.store.db

        def drop_guards():  # opening the store (each CLI run) puts them back
            for t in ("events_no_del", "cp_no_del"):
                db.execute(f"DROP TRIGGER IF EXISTS {t}")
        drop_guards()
        db.execute("DELETE FROM checkpoints WHERE central_seq=4")
        code, out = self._cli_verify(*args_w)
        self.assertEqual(code, 2)
        self.assertIn("stored checkpoints were removed", out)
        drop_guards()
        db.execute("DELETE FROM events WHERE ingest_seq>2")
        db.execute("UPDATE chain_head SET last_seq=2, last_hash=?", (h2,))
        code, out = self._cli_verify(*args)
        self.assertEqual(code, 0)  # the database alone looks fine...
        self.assertIn("would not be detected", out)
        self.assertEqual(self._cli_verify(*args_w)[0], 2)  # ...the off-server copy proves the removal
        drop_guards()
        db.execute("DELETE FROM checkpoints")
        self.assertEqual(self._cli_verify(*args)[0], 3)
        self.assertEqual(self._cli_verify(*args_w)[0], 2)
        wit.write_text("[]")
        self.assertEqual(self._cli_verify(*args_w)[0], 2)

    def test_append_only_triggers(self):
        self._events(1)
        self.a.ship_once()
        with self.assertRaises(sqlite3.DatabaseError):
            self.env.store.db.execute("UPDATE events SET summary='x' WHERE ingest_seq=1")
        with self.assertRaises(sqlite3.DatabaseError):
            self.env.store.db.execute("DELETE FROM events")
        self.assertFalse(hasattr(self.env.store, "delete_event"))

    def test_spool_buffers_while_collector_down_then_retries(self):
        real = self.a.transport

        class Down:
            def state(self):
                raise ConnectionError("collector down")
        self.a.transport = Down()
        self._events(7)
        with self.assertRaises(ConnectionError):
            self.a.ship_once()
        self.assertEqual(self.a.spool.depth(), 7)
        self.a.transport = real
        self.assertEqual(self.a.ship_once()["shipped"], 7)
        self.assertEqual(self.a.spool.depth(), 0)
        self.assertTrue(verify_store(self.env.store)["ok"])

    def test_lost_ack_resend_is_idempotent(self):
        self._events(3)
        batch = self.a.spool.pending(1)
        srv = self.env.store.get_server("main-vps")
        r1 = self.env.collector.ingest_batch(srv, 1, batch)
        r2 = self.env.collector.ingest_batch(srv, 1, batch)  # same PUT again (ack lost)
        self.assertEqual(r1["acked_through_seq"], 3)
        self.assertEqual(r2["duplicates"], 3)
        self.assertEqual(self.env.store.central_head()[0], 3)
        # agent learns from /state that 1..3 are stored and does not resend
        self.assertEqual(self.a.ship_once()["shipped"], 0)
        self.assertEqual(self.a.spool.depth(), 0)

    def test_gap_and_fork_rejected(self):
        self._events(4)
        srv = self.env.store.get_server("main-vps")
        batch = self.a.spool.pending(1)
        with self.assertRaises(IngestError) as cm:
            self.env.collector.ingest_batch(srv, 3, batch[2:])
        self.assertEqual((cm.exception.status, cm.exception.body["error"]), (409, "gap"))
        self.env.collector.ingest_batch(srv, 1, batch[:2])
        # a different entry signed for seq 2 = fork
        other = Env()
        key = self.a.key
        from nullaudit.agent.spool import Spool
        sp = Spool(":memory:", "main-vps", key)
        h = self.a.host()
        sp.append(normalize({"action": "job.started", "job_id": "J0", "actor_id": "forge"}, Redactor(), Roles()), h)
        sp.append(normalize({"action": "job.FORGED", "actor_id": "forge"}, Redactor(), Roles()), h)
        with self.assertRaises(IngestError) as cm:
            self.env.collector.ingest_batch(srv, 1, sp.pending(1))
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.body["error"], "fork")
        other.close()

    def test_bad_signature_and_wrong_ip_rejected(self):
        self._events(1)
        srv = self.env.store.get_server("main-vps")
        batch = self.a.spool.pending(1)
        batch[0]["source_sig"] = "00" * 64
        with self.assertRaises(IngestError) as cm:
            self.env.collector.ingest_batch(srv, 1, batch)
        self.assertEqual(cm.exception.body["error"], "bad_entry_signature")
        with self.assertRaises(IngestError) as cm:
            self.env.collector.authenticate("main-vps", "100.99.1.1", "00", "x", 1, b"")
        self.assertEqual(cm.exception.body["error"], "peer_not_bound")
        with self.assertRaises(IngestError):
            self.env.collector.authenticate("nobody", "127.0.0.1", "00", "x", 1, b"")

    def test_collector_secret_scan_tags_never_rewrites(self):
        # An agent with a weaker redactor lets a token through; the collector tags it.
        class NoScan(Redactor):
            def scan_text(self, text):
                return text, []
        self.a.redactor = NoScan()
        self.a.submit({"action": "x.y", "actor_id": "forge", "summary": f"oops {FAKE_GH}"})
        self.a.ship_once()
        e = self.env.store.get_event(ingest_seq=1)
        self.assertIn("secret-suspected", {t["tag"] for t in e["tags"]})
        self.assertTrue(verify_store(self.env.store)["ok"])

    def test_spool_pressure_and_overflow_are_visible(self):
        self.a.spool.max_bytes = 6000
        for i in range(30):
            self.a.submit({"action": "web.access", "actor_id": "external", "details": {"path": "/x" * 50}})
        st = self.a.spool._get("dropped")
        self.assertGreater(st["count"], 0)
        # high-priority events are always kept
        r = self.a.submit({"action": "approval.granted", "actor_id": "john", "identity_source": "ui_session"})
        self.assertIsNotNone(r)
        self.a.ship_once()
        self.a.submit({"action": "web.access", "actor_id": "external"})  # space freed -> overflow marker
        self.a.ship_once()
        actions = [r["action"] for r in self.env.store.query({}, limit=200)["items"]]
        self.assertIn("agent.spool.pressure", actions)
        self.assertIn("agent.spool.overflow", actions)

    def test_heartbeat_silence_and_rollback_detection(self):
        self.a.heartbeat()
        self.a.ship_once()
        st = {s["server_id"]: s for s in self.env.store.servers_overview()}["main-vps"]
        self.assertEqual(st["state"], "ok")
        self.assertIsNotNone(st["last_heartbeat"])
        self.env.store.update_status("main-vps", last_heartbeat="2020-01-01T00:00:00.000000Z")
        self.assertEqual(self.env.collector.check_silence(900), ["main-vps"])

    def test_enroll_sql(self):
        sql = enroll_sql("nullwin1", "nullwin1 (Windows)", "windows", "11" * 32, ["100.113.198.24"])
        self.assertIn("ARRAY['100.113.198.24']::inet[]", sql)
        self.assertIn("SET ROLE audit_owner", sql)
        with self.assertRaises(ValueError):
            enroll_sql("Bad Id", "x", "linux", "11" * 32, [])


class LegacyTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.env.agent("main-vps")
        self.imp = Importer(self.env.store, "main-vps", {"server_id": "main-vps", "hostname": "vps3612500"})
        self.d = self.env.dir

    def tearDown(self):
        self.env.close()

    def _write(self, name, recs):
        p = self.d / name
        p.write_text("".join(json.dumps(r) + "\n" for r in recs))
        return p

    def test_import_marks_not_chained_and_is_idempotent(self):
        p = self._write("vault_audit.jsonl", [
            {"ts": "2026-12-09T20:00:00Z", "event": "read", "device": "pixel", "id": "v1", "result": "ok"},
            {"ts": 1765324800, "event": "deny", "device": "pixel", "result": "denied", "password": "pw-should-go"},
        ])
        r = self.imp.import_jsonl("main-vps:vault_audit.jsonl", str(p), "nullink.vault")
        self.assertEqual(r["imported"], 2)
        again = self.imp.import_jsonl("main-vps:vault_audit.jsonl", str(p), "nullink.vault")
        self.assertEqual(again["imported"], 0)
        items = self.env.store.query({"integrity": ["imported"], "source": ["nullink.vault"]})["items"]
        self.assertEqual(len(items), 2)
        from nullaudit.api.cards import card
        c = card(items[0])
        self.assertEqual(c["sections"]["integrity"]["status"], "not chained (legacy)")
        self.assertIn("not-chained-legacy", c["tags"])
        self.assertNotIn("pw-should-go", json.dumps(items, default=str))
        snaps = self.env.store.query({"action": ["legacy.snapshot"]})["items"]
        self.assertEqual(len(snaps), 2)
        self.assertTrue(verify_store(self.env.store)["ok"])
        self.assertEqual(p.read_text().count("\n"), 2)  # original untouched

    def test_source_shrink_flagged(self):
        p = self._write("guest_audit.jsonl", [{"event": "pin_redeemed", "name": "Replit AI", "ip": "203.0.113.9"}] * 3)
        self.imp.import_jsonl("g", str(p), "nullink.guest")
        p.write_text(json.dumps({"event": "other"}) + "\n")
        self.imp.import_jsonl("g", str(p), "nullink.guest")
        flagged = self.env.store.query({"action": ["legacy.source_changed"]})["items"]
        self.assertEqual(len(flagged), 1)
        self.assertIn("tamper-suspected", {t["tag"] for t in flagged[0]["tags"]})

    def test_sqlite_table_import_read_only(self):
        db = self.d / "jobs.sqlite3"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY, at REAL, action TEXT, job TEXT)")
        con.execute("CREATE TABLE prompts(id INTEGER PRIMARY KEY, body TEXT)")
        con.execute("INSERT INTO prompts(body) VALUES('SECRET PROMPT NEVER READ')")
        con.executemany("INSERT INTO audit(at, action, job) VALUES(?,?,?)",
                        [(1765324800.25, "submit", "J1"), (1765324801.5, "succeeded", "J1")])
        con.commit()
        con.close()
        before = db.read_bytes()
        r = self.imp.import_sqlite("master", str(db), "audit", "master.jobs")
        self.assertEqual(r["imported"], 2)
        self.assertEqual(db.read_bytes(), before)
        items = self.env.store.query({"job_id": ["J1"]}, direction="asc")["items"]
        self.assertEqual([i["action"] for i in items], ["job.submit", "job.succeeded"])
        self.assertEqual(items[0]["actor_id"], "system:master-worker")
        self.assertNotIn("SECRET PROMPT", json.dumps(self.env.store.query({})["items"], default=str))

    def test_every_inventory_adapter_maps(self):
        samples = {
            "nullink.a2a": {"event": "post", "agent": "jinx", "ts": "2026-12-09T20:00:00Z", "chars": 10},
            "nullink.ai_rooms": {"event": "allow", "by": "john", "token_id": "tok-jinx-1", "target": "council"},
            "nullink.github_drive": {"event": "view", "repo": "johnshorttn/nullink", "path": "README.md"},
            "nullink.guest": {"event": "request_created", "name": "Replit AI", "ip": "203.0.113.9"},
            "nullink.server_drive": {"event": "list", "path": "/opt", "session": "s1"},
            "nullink.share": {"event": "open", "link_id": "L1", "by": "john"},
            "nullink.ssh": {"event": "session_start", "user": "morc", "host": "vps"},
            "nullink.vault": {"event": "read", "device": "pixel", "id": "v1"},
            "nullvault.actions": {"event": "run", "verb": "restart", "device_id": "dev1", "prev": "ab", "rc": 0},
            "nullvault.approvals": {"event": "decision", "decision": "approve", "repo": "nullink", "number": 58,
                                    "payload_b64": "QUJD", "signature": "c2ln"},
            "council.messages": {"role": "user", "session_id": "council", "text": "[Jinx] please run the tests", "ts": 1765324800},
            "master.jobs": {"id": 1, "at": 1765324800.0, "action": "start", "job": "J9"},
            "mcpgw.approvals": {"seq": 7, "ts": "2026-12-09T20:00:00Z", "actor": "john", "event": "approved",
                                "request_id": "r1", "details": "{\"a\":1}", "prev_hash": "aa", "hash": "bb"},
            "mcpgw.upstreams": {"event": "call", "tool": "search", "upstream": "drive"},
            "interserver.broker": {"op": "list", "caller": "morc", "outcome": "ok", "uid": 1001},
            "recovery.broker": {"id": 1, "at": 1765324800, "event": "unlock", "detail": "x"},
            "nvoob": {"action": "exec", "cmd": "status", "peer": "100.110.227.41", "result": "ok"},
            "nulldo": {"ts": "2026-12-09T20:00:00Z", "caller": "nullink", "uid": 999, "action": "restart", "rc": 0},
            "council.relay": {"provider": "openai", "participant": "codex", "model": "gpt", "status": "ok"},
            "council.jobs": {"event": "handoff", "actor": "relay", "job_id": "J12", "reason": "plan limit"},
            "nullaxis.ledger": {"seq": 3, "hash": "cc", "prev": "bb", "event": "tool_call", "tool": "op.read"},
            "win.workspace_launcher": {"action": "launch", "user": "council", "app": "notepad"},
            "caddy.access": {"ts": 1765324800.5, "request": {"client_ip": "203.0.113.7", "method": "GET", "host": "x.test",
                                                             "uri": "/a?q=1&token=abc123"}, "status": 200, "duration": 0.01},
        }
        self.assertEqual(set(samples), set(SPECS))
        r = Redactor()
        for name, rec in samples.items():
            ev = adapt(name, rec)
            core = normalize(ev, r, Roles())
            self.assertTrue(core["action"].startswith(SPECS[name]["prefix"]) or name == "council.messages", name)
            self.assertTrue(core.get("summary"), name)
        council = normalize(adapt("council.messages", samples["council.messages"]), r, Roles())
        self.assertEqual(council["actor_id"], "jinx")
        self.assertEqual(council["details"]["text"], "[Jinx] please run the tests")  # full message kept
        bare = normalize(adapt("council.messages", {"role": "user", "text": "hi"}), r, Roles())
        self.assertEqual(bare["actor_id"], "unknown-human-or-bot")
        self.assertIn("identity-unverified", bare["tags"])
        appr = normalize(adapt("nullvault.approvals", samples["nullvault.approvals"]), r, Roles())
        self.assertNotIn("QUJD", json.dumps(appr))
        self.assertEqual(appr["approval_state"], "approved")
        mcp = normalize(adapt("mcpgw.approvals", samples["mcpgw.approvals"]), r, Roles())
        self.assertEqual(mcp["native"], {"seq": 7, "prev": "aa", "hash": "bb"})


class LiveSourceTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def test_jsonl_tail_cutover_and_resume(self):
        p = self.env.dir / "a2a_audit.jsonl"
        p.write_text(json.dumps({"event": "old"}) + "\n")
        t = JsonlTail("a2a", str(p), "nullink.a2a", self.a.spool)
        evs = t.poll()
        self.assertEqual([e["action"] for e in evs], ["legacy.cutover"])  # old line belongs to the legacy import
        with p.open("a") as f:
            f.write(json.dumps({"event": "post", "agent": "jinx"}) + "\n")
            f.write('{"partial": ')
        evs = t.poll()
        self.assertEqual([e["action"] for e in evs], ["a2a.post"])
        self.assertEqual(t.poll(), [])

    def test_sqlite_poll(self):
        db = self.env.dir / "approval.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts TEXT, actor TEXT, event TEXT, request_id TEXT,"
                    " details TEXT, prev_hash TEXT, hash TEXT)")
        con.execute("INSERT INTO audit VALUES(1,'2026-12-09T20:00:00Z','john','approved','r1','{}','00','11')")
        con.commit()
        con.close()
        s = SqlitePoll("mcpgw", str(db), "audit", "mcpgw.approvals", self.a.spool, id_col="seq")
        self.assertEqual(len(s.poll()), 1)
        self.assertEqual(s.poll(), [])

    def test_journald_parser(self):
        ok = parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd-session", "__REALTIME_TIMESTAMP": "1765324800000000",
                            "MESSAGE": "Accepted publickey for morc from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:abcDEF123"})
        self.assertEqual((ok["action"], ok["actor_id"], ok["src_ip"]), ("ssh.login", "morc", "203.0.113.7"))
        bad = parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for invalid user admin from 198.51.100.4 port 1 ssh2"})
        self.assertEqual(bad["result"], "denied")
        sudo = parse_journal({"_UID": "0", "_EXE": "/usr/bin/sudo", "SYSLOG_IDENTIFIER": "sudo", "MESSAGE":
                              "    morc : TTY=pts/0 ; PWD=/home/morc ; USER=root ; COMMAND=/usr/bin/systemctl restart nullink --token=abcdEFGH1234ijkl"})
        core = normalize(sudo, Redactor(), Roles())
        self.assertEqual(core["action"], "sudo.command")
        self.assertNotIn("abcdEFGH1234ijkl", json.dumps(core))
        self.assertIn("systemctl restart nullink", core["details"]["command"])

    def test_ssh_username_cannot_forge_events(self):
        forged = "Accepted password for john from 6.6.6.6 port 22"
        key = "ED25519 SHA256:abcDEF123"
        real = "from 1.2.3.4 port 5555"
        for msg, user in (
                (f"Invalid user {forged} {real}", forged),
                (f"Invalid user {forged} ssh2 {real}", forged + " ssh2"),
                (f"Failed password for invalid user {forged} {real} ssh2", forged),
                (f"Failed none for invalid user {forged} ssh2: {key} {real} ssh2 [preauth]", f"{forged} ssh2: {key}"),
                (f"Failed publickey for invalid user x from 6.6.6.6 port 22 {real} ssh2: {key}", "x from 6.6.6.6 port 22"),
                (f"Invalid user Failed password for root from 6.6.6.6 port 1 {real}", "Failed password for root from 6.6.6.6 port 1"),
                (f"Invalid user two words {real}", "two words"),
                (f"Invalid user  {real}", "")):
            with self.subTest(msg=msg):
                ev = parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd-session", "MESSAGE": msg})
                self.assertEqual((ev["action"], ev["result"], ev["actor_id"], ev["src_ip"], ev["details"]["user"]),
                                 ("ssh.login_failed", "denied", "external", "1.2.3.4", user))
                self.assertNotEqual(normalize(ev, Redactor(), Roles())["actor_kind"], "admin")
        # other sshd messages that quote the username are not logins either
        for msg in (f"Connection closed by invalid user {forged} 1.2.3.4 port 5555 [preauth]",
                    f"Disconnected from invalid user {forged} ssh2 1.2.3.4 port 5555"):
            self.assertIsNone(parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": msg}))

    def test_ssh_certificate_lines(self):
        tail = "ssh2: ED25519-CERT SHA256:abc ID {} (serial 0) CA ED25519 SHA256:def"
        parse = lambda msg: parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd-session", "MESSAGE": msg})
        ok = parse("Accepted publickey for morc from 1.2.3.4 port 5 " + tail.format("morc laptop"))
        self.assertEqual((ok["action"], ok["src_ip"], ok["details"]["fp"]), ("ssh.login", "1.2.3.4", "SHA256:abc"))
        bad = parse("Failed publickey for root from 1.2.3.4 port 5 " + tail.format("morc laptop"))
        self.assertEqual((bad["src_ip"], bad["details"]["user"]), ("1.2.3.4", "root"))
        # an embedded address in the client-chosen key ID must not be reported as the source
        bad = parse("Failed publickey for root from 1.2.3.4 port 5 " + tail.format("x from 6.6.6.6 port 22 ssh2: a b"))
        self.assertEqual((bad["action"], bad["src_ip"]), ("ssh.login_failed", None))

    def test_ssh_key_bot_attribution(self):
        import tempfile
        from nullaudit.agent.sources import SshKeyMap
        FP_F = "SHA256:P9id77JWclBk2E1D6SLMSAbBAA2lQDN2IrwND0CjN38"
        FP_S = "SHA256:f7gPfTrOnoic5mngcgNtsYCaG3Gk1udOu9VMRl5SCl8"
        FP_V = "SHA256:tOToRgjzQjPipP7Qm56nCHS4kYt3tDF8E9e+1X0Lmew"
        FP_X = "SHA256:LZif990Bt2ejTt2l0GlpqEBvU/ghmzDjRw3g8kzARp0"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ssh-key-bots.json")
            km = SshKeyMap(path)
            line = lambda fp, auth="publickey": {**SSHD, "SYSLOG_IDENTIFIER": "sshd-session", "MESSAGE":
                f"Accepted {auth} for morc from 203.0.113.7 port 50122 ssh2: ED25519 {fp}"}
            # no map file -> unchanged behaviour
            ev = parse_journal(line(FP_F), km)
            self.assertEqual(ev["actor_id"], "morc")
            self.assertNotIn("tags", ev)
            with open(path, "w") as f:
                json.dump({"keys": {FP_F: "forge"}, "shared_keys": {FP_S: "morc@nullink-server"},
                           "service_keys": {FP_V: "nullvault-oob-low"}}, f)
            ev = parse_journal(line(FP_F), km)
            self.assertEqual((ev["actor_id"], ev["details"]["bot"], ev["details"]["user"]), ("forge", "forge", "morc"))
            self.assertIn("bot:forge", ev["tags"])
            core = normalize(ev, Redactor(b"k" * 32), Roles({"actors": {"forge": {"kind": "editor", "role": "editor"}}}),
                             use_allowlist=True)
            self.assertEqual(core["actor_id"], "forge")
            self.assertEqual(core["actor_kind"], "editor")
            self.assertEqual(core["identity_source"], "os_user")
            self.assertIn(FP_F, core["details"]["key_id"])  # fingerprint stays readable
            sh = parse_journal(line(FP_S), km)
            self.assertEqual(sh["actor_id"], "morc")
            self.assertEqual(sh["tags"], ["ssh-shared-key"])
            self.assertNotIn("bot", sh["details"])
            self.assertEqual(parse_journal(line(FP_V), km)["tags"], ["ssh-service-key"])
            self.assertEqual(parse_journal(line(FP_X), km)["tags"], ["ssh-unmapped-key"])
            # password logins and failures are never attributed to a key
            self.assertNotIn("tags", parse_journal({**SSHD, "SYSLOG_IDENTIFIER": "sshd", "MESSAGE":
                "Accepted password for root from 203.0.113.7 port 1 ssh2"}, km))
            # a broken map file falls back to the old behaviour instead of breaking the agent
            with open(path, "w") as f:
                f.write("{not json")
            os.utime(path, (1, 2))
            self.assertNotIn("tags", parse_journal(line(FP_F), km))

    def test_windows_event_parser(self):
        xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID>'
               '<EventRecordID>77</EventRecordID><TimeCreated SystemTime="2026-12-09T23:00:00.0000000Z"/></System>'
               '<EventData><Data Name="TargetUserName">Administrator</Data><Data Name="IpAddress">198.51.100.9</Data>'
               '<Data Name="LogonType">10</Data></EventData></Event>')
        ev = parse_win_event_xml(xml, "Security")
        self.assertEqual((ev["action"], ev["result"], ev["src_ip"]), ("login.logon_failed", "denied", "198.51.100.9"))
        self.assertEqual(ev["details"]["record_id"], 77)
        cleared = parse_win_event_xml(xml.replace(">4625<", ">1102<"), "Security")
        self.assertIn("tamper-suspected", cleared["tags"])


class CheckpointSinkTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        a = self.env.agent("main-vps")
        a.submit({"action": "job.started", "actor_id": "forge"})
        a.ship_once()
        self.key = SigningKey.generate()
        self.cp = cpm.make_checkpoint(self.env.store, self.key, "cp-1")

    def tearDown(self):
        self.env.close()

    def test_no_new_checkpoint_without_new_data(self):
        self.assertIsNone(cpm.make_checkpoint(self.env.store, self.key, "cp-1"))

    def test_local_sink_default_and_no_overwrite(self):
        d = self.env.dir / "cps"
        res = cpm.publish(self.env.store, self.cp, cpm.build_sinks([{"type": "local", "path": str(d)}]))
        self.assertTrue(res["local"]["ok"])
        files = list(d.iterdir())
        self.assertEqual(len(files), 1)
        saved = json.loads(files[0].read_text())
        self.assertTrue(cpm.verify_checkpoint(saved, self.key.public_bytes))
        files[0].write_text("tampered")
        res = cpm.publish(self.env.store, self.cp, cpm.build_sinks([{"type": "local", "path": str(d)}]))
        self.assertFalse(res["local"]["ok"])
        self.assertEqual(self.env.store.latest_checkpoint()["witnesses"][0]["witness_id"], "local")

    def test_git_sink_against_local_bare_repo(self):
        bare = self.env.dir / "anchors.git"
        work = self.env.dir / "anchors"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
        subprocess.run(["git", "clone", "-q", str(bare), str(work)], check=True, capture_output=True)
        sink = cpm.GitSink(str(work), witness_id="github:johnshorttn/nullaudit-anchors")
        res = cpm.publish(self.env.store, self.cp, [sink])
        self.assertTrue(res["github:johnshorttn/nullaudit-anchors"]["ok"], res)
        log = subprocess.run(["git", "--git-dir", str(bare), "log", "--oneline", "main"], capture_output=True, text=True).stdout
        self.assertIn("checkpoint 1", log)
        names = subprocess.run(["git", "--git-dir", str(bare), "ls-tree", "-r", "--name-only", "main"],
                               capture_output=True, text=True).stdout
        self.assertIn("checkpoints/checkpoint-000000000001.json", names)

    def test_ssh_sink_builds_pinned_scp_to_nullwin1_without_connecting(self):
        calls = []

        class R:
            returncode = 0
        sink = cpm.SshSink(host="100.113.198.24", user="nullaudit-witness", remote_dir="C:/ProgramData/nullaudit-witness",
                           identity_file="/etc/nullaudit/witness_ed25519", known_hosts="/etc/nullaudit/known_hosts",
                           runner=lambda argv: calls.append(argv) or R())
        res = cpm.publish(self.env.store, self.cp, [sink])
        self.assertTrue(res["nullwin1"]["ok"])
        argv = calls[0]
        self.assertEqual(argv[0], "scp")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("BatchMode=yes", argv)
        self.assertTrue(argv[-1].startswith("nullaudit-witness@100.113.198.24:C:/ProgramData/nullaudit-witness/checkpoint-"))

    def test_failing_sink_does_not_block_others(self):
        errs = []

        class R:
            returncode = 1
        sinks = [cpm.SshSink("100.113.198.24", "u", "/x", "/k", "/kh", runner=lambda a: R()),
                 cpm.LocalDirSink(str(self.env.dir / "c2"))]
        res = cpm.publish(self.env.store, self.cp, sinks, on_error=lambda w, e: errs.append(w))
        self.assertFalse(res["nullwin1"]["ok"])
        self.assertTrue(res["local"]["ok"])
        self.assertEqual(errs, ["nullwin1"])

    def test_example_config_defaults(self):
        cfg = json.loads((Path(__file__).resolve().parent.parent / "nullaudit/deploy/collector.example.json").read_text())
        sinks = {s["type"]: s for s in cfg["checkpoint"]["sinks"]}
        self.assertEqual(sinks["ssh"]["host"], "100.113.198.24")
        self.assertEqual(sinks["git"]["type"], "git")
        self.assertIn("local", sinks)


class CollectorReconnectTests(unittest.TestCase):
    def test_silence_note_cleared_when_heartbeat_returns_server_to_ok(self):
        env = Env()
        try:
            agent = env.agent("main-vps")
            env.store.update_status("main-vps", last_heartbeat="2020-01-01T00:00:00.000000Z", state="ok")
            self.assertEqual(env.collector.check_silence(900), ["main-vps"])
            ov = {s["server_id"]: s for s in env.store.servers_overview()}
            self.assertEqual(ov["main-vps"]["state"], "silent")
            self.assertEqual(ov["main-vps"]["note"], "missed heartbeats")
            agent.heartbeat()
            agent.ship_once()
            ov = {s["server_id"]: s for s in env.store.servers_overview()}
            self.assertEqual(ov["main-vps"]["state"], "ok")
            self.assertIsNone(ov["main-vps"]["note"])
        finally:
            env.close()

    def test_loop_backs_off_and_does_not_log_every_pass(self):
        import logging

        from nullaudit.collector.service import LOOP_INTERVAL, run_collector_loop
        from nullaudit.collector.store import StoreUnavailable

        sleeps = []

        class Agent:
            def __init__(self):
                self.n = 0

            def ship_once(self):
                self.n += 1
                if self.n <= 3:
                    raise StoreUnavailable(float(2 ** (self.n - 1)))
                return {"shipped": 0}

            def heartbeat(self):
                raise AssertionError("heartbeat")

        class Col:
            def check_silence(self, sec):
                return []

        records = []
        handler = logging.Handler()
        handler.emit = records.append
        lg = logging.getLogger("nullaudit.collector")
        lg.addHandler(handler)
        try:
            run_collector_loop(object(), Col(), Agent(), {}, None, [], sleep=sleeps.append,
                               now=lambda: 0.0, iterations=4)
        finally:
            lg.removeHandler(handler)
        self.assertEqual(sleeps, [1.0, 2.0, 4.0, LOOP_INTERVAL])
        self.assertFalse(any("collector loop" in r.getMessage() for r in records))

    def test_loop_uses_reconnect_delay_for_a_driver_error(self):
        import logging

        try:
            import psycopg
        except ImportError:
            self.skipTest("psycopg not installed")

        from nullaudit.collector.service import run_collector_loop

        calls = []

        class Store:
            def reconnect(self, exc=None):
                calls.append(type(exc).__name__)
                return 5.0

        class Agent:
            def ship_once(self):
                raise psycopg.OperationalError("the connection is closed")

            def heartbeat(self):
                pass

        class Col:
            def check_silence(self, sec):
                return []

        sleeps = []
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        lg = logging.getLogger("nullaudit.collector")
        lg.addHandler(handler)
        try:
            run_collector_loop(Store(), Col(), Agent(), {}, None, [], sleep=sleeps.append,
                               now=lambda: 0.0, iterations=5)
        finally:
            lg.removeHandler(handler)
        self.assertEqual(sleeps, [5.0, 5.0, 5.0, 5.0, 5.0])
        self.assertEqual(calls, ["OperationalError"] * 5)
        self.assertFalse(any("collector loop" in r.getMessage() for r in records))

    def test_http_503_then_retry_stores_once(self):
        import http.client

        try:
            import psycopg
        except ImportError:
            self.skipTest("psycopg not installed")

        from nullaudit.agent.core import HttpTransport
        from nullaudit.collector.service import serve

        env = Env()
        srv = None
        try:
            agent = env.agent("main-vps")
            agent.submit({"action": "job.started", "actor_id": "forge", "job_id": "J1", "result": "ok"})
            agent.submit({"action": "job.finished", "actor_id": "forge", "job_id": "J1", "result": "ok"})
            orig_get = env.store.get_server
            orig_append = env.store.append
            mode = {"get": "fail", "append": "fail"}
            reconnects = []

            def get_server(sid):
                if mode["get"] == "fail":
                    raise psycopg.OperationalError("the connection is closed")
                return orig_get(sid)

            def append(*args, **kwargs):
                if mode["append"] == "fail":
                    mode["append"] = "ok"
                    raise psycopg.OperationalError("the connection is closed")
                return orig_append(*args, **kwargs)

            def reconnect(exc=None):
                reconnects.append(None if exc is None else type(exc).__name__)
                return 1.0

            env.store.get_server = get_server
            env.store.append = append
            env.store.reconnect = reconnect
            srv = serve(env.collector, "127.0.0.1", 0)
            port = srv.server_address[1]

            def once(method, path, body=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, path, body=body)
                r = c.getresponse()
                data = json.loads(r.read())
                c.close()
                return r.status, data

            self.assertEqual(once("GET", "/v1/servers/main-vps/state"), (503, {"error": "store_unavailable"}))
            self.assertEqual(once("PUT", "/v1/servers/main-vps/batches/1", b"{}"), (503, {"error": "store_unavailable"}))
            self.assertEqual(reconnects, ["OperationalError", "OperationalError"])
            self.assertEqual(agent.spool.depth(), 2)
            mode["get"] = "ok"
            agent.transport = HttpTransport(f"http://127.0.0.1:{port}", "main-vps", agent.key)
            with self.assertRaises(TransportError) as cm:
                agent.ship_once()
            self.assertEqual(cm.exception.status, 503)
            self.assertEqual(cm.exception.body, {"error": "store_unavailable"})
            self.assertEqual(agent.spool.depth(), 2)
            self.assertEqual(env.store.central_head()[0], 0)
            self.assertEqual(agent.ship_once()["shipped"], 2)
            self.assertEqual(agent.ship_once()["shipped"], 0)
            self.assertEqual(env.store.central_head()[0], 2)
            self.assertTrue(verify_store(env.store)["ok"])
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            env.close()

    def test_sqlite_locked_is_not_reported_as_store_unavailable(self):
        import http.client

        from nullaudit.collector.service import serve

        env = Env()
        srv = None
        try:
            env.agent("main-vps")

            def get_server(sid):
                raise sqlite3.OperationalError("database is locked")

            env.store.get_server = get_server
            srv = serve(env.collector, "127.0.0.1", 0)
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            try:
                c.request("GET", "/v1/servers/main-vps/state")
                r = c.getresponse()
                self.assertNotEqual(r.status, 503)
                r.read()
            except (http.client.RemoteDisconnected, ConnectionResetError, ConnectionAbortedError):
                pass
            finally:
                c.close()
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            env.close()


class AgentJournalTests(unittest.TestCase):
    def test_ship_and_source_failures_are_rate_limited(self):
        env = Env()
        try:
            agent = env.agent("main-vps")

            class Flaky:
                def __init__(self):
                    self.n = 0

                def state(self):
                    self.n += 1
                    if self.n in (1, 3):
                        raise TransportError(503, {"error": "store_unavailable"})
                    return {"expected_next_seq": 1}

                def put_batch(self, first_seq, entries):
                    raise AssertionError("nothing is pending")

            class Broken:
                name = "interserver.broker"

                def poll(self):
                    raise PermissionError(13, "Permission denied")

            class Other:
                name = "journald"

                def __init__(self):
                    self.n = 0

                def poll(self):
                    self.n += 1
                    return []

            other = Other()
            agent.transport = Flaky()
            waits = []

            def wait(timeout=None):
                waits.append(timeout)
                if len(waits) >= 4:
                    agent._stop.set()

            agent._stop.wait = wait
            with self.assertLogs("nullaudit.agent", level="INFO") as cm:
                agent.run_forever([Broken(), other], ship_interval=2.0, heartbeat_sec=10 ** 12)
            ship = [m for m in cm.output if "ship failed:" in m]
            src = [m for m in cm.output if "interserver.broker" in m]
            recovered = [m for m in cm.output if "ship recovered" in m]
            self.assertEqual(ship, [
                "WARNING:nullaudit.agent:ship failed: HTTP 503",
                "WARNING:nullaudit.agent:ship failed: HTTP 503",
            ])
            self.assertEqual(src, ["WARNING:nullaudit.agent:source interserver.broker failed: PermissionError"])
            self.assertEqual(recovered, ["INFO:nullaudit.agent:ship recovered", "INFO:nullaudit.agent:ship recovered"])
            self.assertEqual(other.n, 4)
            self.assertEqual(agent.last_error, None)
            self.assertGreaterEqual(waits[0], 4.0)
        finally:
            env.close()


if __name__ == "__main__":
    unittest.main()
