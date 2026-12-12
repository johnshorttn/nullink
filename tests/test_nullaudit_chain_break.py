"""NullAudit: the 2026-12-12 spool race (seq linked to genesis) and the explicit, one-shot,
root-authorized recovery for a known chain break (integrity.chain_break)."""
import json
import os
import re
import stat
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nullaudit import chain
from nullaudit.agent.core import Agent, TransportError
from nullaudit.agent.spool import Spool, SpoolStateError
from nullaudit.canon import canonicalize
from nullaudit.cli import spool_break, verify_store
from nullaudit.collector import breaks
from nullaudit.collector.ingest import LocalTransport
from nullaudit.event import normalize, now_utc, uuid7
from nullaudit.keys import SigningKey
from nullaudit.redact import Redactor
from tests.nullaudit_helpers import Env

SQL_DIR = Path(__file__).resolve().parent.parent / "nullaudit/sql"


def _append_with_prev(spool: Spool, prev: bytes, host: dict, action: str = "jobq.job.ack") -> dict:
    """Write one entry exactly as the racing agent did: correct seq, signed, but prev_hash forced."""
    with spool._lock:
        seq, _ = spool.head()
        seq += 1
        core = normalize({"action": action, "actor_id": "system:jobq", "actor_kind": "system",
                          "identity_source": "agent", "result": "ok"}, Redactor(), None)
        entry = dict(core)
        entry.update(event_id=uuid7(), server_id=spool.server_id, server_seq=seq, prev_hash=prev.hex(), host=host)
        entry = {k: v for k, v in entry.items() if v is not None}
        canonical = canonicalize(entry)
        h = chain.entry_hash(canonical)
        spool.db.execute("BEGIN IMMEDIATE")
        spool.db.execute("INSERT INTO outbox(server_seq,event_id,canonical,prev_hash,entry_hash,source_sig,created_at)"
                         " VALUES(?,?,?,?,?,?,?)", (seq, entry["event_id"], canonical, prev, h, spool.key.sign(h), now_utc()))
        spool._set("last_seq", seq)
        spool._set("last_hash", h.hex())
        spool.db.execute("COMMIT")
    return {"seq": seq, "entry_hash": h}


class BreakEnv(Env):
    """Env plus the collector's own chain and an authorization directory owned by this uid."""

    def __init__(self):
        super().__init__()
        ckey = SigningKey.generate()
        self.store.register_server("collector", "collector", "linux", ckey.public_bytes, [])
        self.internal = Agent({"server_id": "collector", "hostname": "collector.test"}, ckey,
                              spool=Spool(str(self.dir / "collector.spool"), "collector", ckey),
                              transport=LocalTransport(self.collector, "collector"), roles=self.roles)
        self.collector.internal = self.internal
        self.auth_dir = self.dir / "chain-breaks"
        self.collector.break_auth_dir = str(self.auth_dir)
        self.collector.break_auth_owner_uid = os.getuid()

    def close(self):
        self.internal.spool.db.close()
        super().close()


class ChainBreakTests(unittest.TestCase):
    def setUp(self):
        self.env = BreakEnv()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def _events(self, n):
        for i in range(n):
            self.a.submit({"action": "job.started", "actor_id": "forge", "identity_source": "a2a_token",
                           "job_id": f"J{i}", "summary": f"job {i}", "result": "ok"})

    def _broken_spool(self):
        """seq 1..3 shipped; 4 normal; 5 linked to genesis (the race); 6..7 follow 5."""
        self._events(3)
        self.a.ship_once()
        self._events(1)
        expected = self.a.spool.head()[1]
        b = _append_with_prev(self.a.spool, chain.server_genesis("main-vps"), self.a.host())
        self._events(2)
        self.assertEqual(b["seq"], 5)
        return {"seq": 5, "expected": expected.hex(), "actual": chain.server_genesis("main-vps").hex(),
                "entry": b["entry_hash"].hex()}

    def _authorize(self, brk, **over):
        args = dict(server_id="main-vps", seq=brk["seq"], expected=brk["expected"], actual=brk["actual"],
                    entry=brk["entry"], reason="spool race on 2026-12-12 linked this entry to genesis")
        args.update(over)
        return breaks.write_authorization(self.env.auth_dir, args.pop("server_id"), args.pop("seq"),
                                          args.pop("expected"), args.pop("actual"), args.pop("entry"),
                                          args.pop("reason"), require_root=False, **args)

    def _break_events(self):
        return breaks.recorded_breaks(self.env.store.chain_break_rows("collector"), "collector")

    def test_unrecorded_break_still_rejected(self):
        self._broken_spool()
        with self.assertRaises(TransportError) as cm:
            self.a.ship_once()
        self.assertEqual((cm.exception.status, cm.exception.body["error"]), (400, "broken_link_in_batch"))
        self.assertEqual(self.env.store.server_head("main-vps")[0], 3)
        self.assertEqual(self._break_events(), [])
        v = verify_store(self.env.store)
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["acknowledged_breaks"], [])

    def test_break_at_batch_start_rejected_without_authorization(self):
        brk = self._broken_spool()
        srv = self.env.store.get_server("main-vps")
        self.env.collector.ingest_batch(srv, 4, self.a.spool.pending(4, limit=1))
        res = self.a.ship_once()  # batch starts exactly at the break -> 409, nothing stored
        self.assertEqual(res["shipped"], 0)
        self.assertEqual(self.a.state, "prev_hash_mismatch")
        self.assertEqual(self.env.store.server_head("main-vps")[0], 4)
        self._authorize(brk)
        self.assertEqual(self.a.ship_once()["shipped"], 3)

    def test_recorded_break_accepted_and_verify_reports_it(self):
        brk = self._broken_spool()
        auth = self._authorize(brk)
        res = self.a.ship_once()
        self.assertEqual(res["shipped"], 4)
        self.assertEqual(self.a.spool.depth(), 0)
        recs = self._break_events()
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual((r["server_id"], r["seq"], r["expected_prev_hash"], r["actual_prev_hash"], r["entry_hash"],
                          r["auth_id"]),
                         ("main-vps", 5, brk["expected"], brk["actual"], brk["entry"], auth["auth_id"]))
        ev = self.env.store.get_event(ingest_seq=r["ack_ingest_seq"])
        self.assertEqual(ev["action"], "integrity.chain_break")
        self.assertEqual(ev["server_id"], "collector")
        self.assertIn("spool race", ev["details"]["reason"])
        v = verify_store(self.env.store)
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["summary"], "chain ok (1 acknowledged break)")
        self.assertEqual(len(v["acknowledged_breaks"]), 1)
        self.assertEqual(v["acknowledged_breaks"][0]["server_id"], "main-vps")
        self.assertEqual(v["acknowledged_breaks"][0]["seq"], 5)
        self.assertEqual(v["acknowledged_breaks"][0]["status"], "recorded and acknowledged")
        self.assertEqual(v["servers"]["main-vps"]["checked"], 7)
        # ingest keeps going normally afterwards, and nothing new is recorded
        self._events(3)
        self.assertEqual(self.a.ship_once()["shipped"], 3)
        self.assertEqual(len(self._break_events()), 1)
        self.assertTrue(verify_store(self.env.store)["ok"])

    def test_wrong_seq_or_hash_rejected(self):
        brk = self._broken_spool()
        for over in ({"actual": "ab" * 32}, {"expected": "cd" * 32}, {"entry": "ef" * 32}, {"seq": 6}):
            for f in self.env.auth_dir.glob("*.json") if self.env.auth_dir.exists() else []:
                f.unlink()
            self._authorize(brk, **over)
            with self.assertRaises(TransportError, msg=over):
                self.a.ship_once()
            self.assertEqual(self._break_events(), [], over)
        self.assertEqual(self.env.store.server_head("main-vps")[0], 3)

    def test_authorization_replay_rejected(self):
        brk = self._broken_spool()
        auth = self._authorize(brk)
        self.a.ship_once()
        # A second break later in the chain, with an authorization that reuses the spent auth_id.
        expected2 = self.a.spool.head()[1]
        b2 = _append_with_prev(self.a.spool, chain.server_genesis("main-vps"), self.a.host())
        doc = dict(auth, seq=b2["seq"], expected_prev_hash=expected2.hex(), entry_hash=b2["entry_hash"].hex())
        p = breaks.auth_path(self.env.auth_dir, "main-vps", b2["seq"])
        p.write_text(json.dumps(doc))
        os.chmod(p, 0o644)
        head = self.env.store.server_head("main-vps")[0]
        res = self.a.ship_once()  # batch starts at the new break -> 409, nothing stored
        self.assertEqual((res["shipped"], self.a.state), (0, "prev_hash_mismatch"))
        self.assertEqual(self.env.store.server_head("main-vps")[0], head)
        self.assertEqual(len(self._break_events()), 1)
        # A recorded break cannot be re-described, and the CLI will not issue a second file for it.
        e = self.env.collector
        self.assertFalse(e._acknowledged_break("main-vps", 5, bytes.fromhex(brk["expected"]),
                                               bytes.fromhex("ab" * 32), bytes.fromhex(brk["entry"])))
        with self.assertRaises(FileExistsError):
            self._authorize(brk)

    def test_expired_or_insecure_authorization_rejected(self):
        brk = self._broken_spool()
        self._authorize(brk, now=datetime.now(timezone.utc) - timedelta(hours=2))
        with self.assertRaises(TransportError):
            self.a.ship_once()
        p = breaks.auth_path(self.env.auth_dir, "main-vps", 5)
        p.unlink()
        self._authorize(brk)
        os.chmod(p, 0o666)  # anyone could have written it
        with self.assertRaises(TransportError):
            self.a.ship_once()
        self.assertEqual(self._break_events(), [])
        self.assertIsNone(breaks.load_authorization(self.env.auth_dir, "main-vps", 5, owner_uid=os.getuid() + 1))

    def test_forged_break_event_from_another_server_is_ignored(self):
        brk = self._broken_spool()
        other = self.env.agent("nullaxis")
        other.submit({"action": "integrity.chain_break", "actor_id": "system:collector", "actor_kind": "system",
                      "identity_source": "agent", "result": "ok",
                      "details": {"server_id": "main-vps", "seq": 5, "expected_prev_hash": brk["expected"],
                                  "actual_prev_hash": brk["actual"], "entry_hash": brk["entry"]}})
        other.ship_once()
        with self.assertRaises(TransportError):
            self.a.ship_once()
        self.assertEqual(self._break_events(), [])

    def test_verify_fails_for_unacknowledged_break(self):
        brk = self._broken_spool()
        self._authorize(brk)
        self.a.ship_once()
        # Same stored rows, but without the collector's acknowledgement: the break is reported.
        v = verify_store(self.env.store, collector_id="not-the-collector")
        self.assertFalse(v["ok"])
        self.assertEqual(v["servers"]["main-vps"]["broken_at"], 5)
        self.assertEqual(v["servers"]["main-vps"]["reason"], "prev_hash mismatch")
        self.assertEqual(v["acknowledged_breaks"], [])

    def test_write_authorization_is_root_only_and_validates(self):
        brk = self._broken_spool()
        if os.geteuid() != 0:
            with self.assertRaises(breaks.AuthorizationError):
                breaks.write_authorization(self.env.auth_dir, "main-vps", 5, brk["expected"], brk["actual"],
                                           brk["entry"], "a long enough reason")
        with self.assertRaises(breaks.AuthorizationError):
            self._authorize(brk, actual=brk["expected"])  # not a break
        with self.assertRaises(breaks.AuthorizationError):
            self._authorize(brk, reason="short")
        doc = self._authorize(brk)
        mode = stat.S_IMODE(os.stat(breaks.auth_path(self.env.auth_dir, "main-vps", 5)).st_mode)
        self.assertEqual(mode, 0o644)
        self.assertRegex(doc["auth_id"], r"^[0-9a-f-]{36}$")

    def test_spool_break_reads_the_link(self):
        brk = self._broken_spool()
        got = spool_break(self.a.spool.path, 5)
        self.assertEqual(got, {"expected_prev_hash": brk["expected"], "actual_prev_hash": brk["actual"],
                               "entry_hash": brk["entry"]})


class SpoolRaceRegressionTests(unittest.TestCase):
    """2026-12-12 21:48:55Z: a ship-side read raced a producer append on the shared sqlite3
    connection (InterfaceError), the append read last_hash as empty and linked seq 84547 to genesis."""

    def setUp(self):
        self.env = Env()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def _submit(self, i=0):
        return self.a.submit({"action": "job.started", "actor_id": "forge", "identity_source": "a2a_token",
                              "job_id": f"J{i}", "result": "ok"})

    def test_empty_head_read_fails_closed_instead_of_linking_genesis(self):
        for i in range(3):
            self._submit(i)
        sp = self.a.spool
        real_get = sp._get

        def flaky(k, default=None):  # what the racing read returned
            return None if k == "last_hash" else real_get(k, default)
        sp._get = flaky
        with self.assertRaises(SpoolStateError):
            self._submit(9)
        sp._get = real_get
        rows = sp.db.execute("SELECT server_seq, prev_hash FROM outbox ORDER BY server_seq").fetchall()
        self.assertEqual([r[0] for r in rows], [1, 2, 3])
        self.assertNotIn(chain.server_genesis("main-vps"), [bytes(r[1]) for r in rows[1:]])
        self._submit(4)  # recovers once the read is sane, linked to seq 3
        self.assertTrue(chain.verify_server_chain("main-vps", [
            {"server_seq": r[0], "canonical": r[1], "entry_hash": r[2], "prev_hash": r[3]}
            for r in sp.db.execute("SELECT server_seq, canonical, entry_hash, prev_hash FROM outbox ORDER BY server_seq")])["ok"])

    def test_state_disagreeing_with_outbox_fails_closed(self):
        self._submit(1)
        self._submit(2)
        self.a.spool._set("last_hash", "00" * 32)
        with self.assertRaises(SpoolStateError):
            self._submit(3)
        self.assertEqual(self.a.spool.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 2)

    def test_concurrent_append_and_ship_reads_keep_the_chain(self):
        sp = self.a.spool
        errs, stop = [], threading.Event()

        def writer(n):
            for i in range(n):
                try:
                    self._submit(i)
                except Exception as exc:  # pragma: no cover - the bug
                    errs.append(type(exc).__name__)

        def reader():
            while not stop.is_set():
                try:
                    sp.pending(1, limit=50)
                    sp.head()
                    sp.last_acked()
                    sp.depth()
                    sp.state()
                except Exception as exc:  # pragma: no cover - the bug
                    errs.append(type(exc).__name__)
        ws = [threading.Thread(target=writer, args=(250,)) for _ in range(2)]
        rs = [threading.Thread(target=reader) for _ in range(2)]
        for t in ws + rs:
            t.start()
        for t in ws:
            t.join()
        stop.set()
        for t in rs:
            t.join()
        self.assertEqual(errs, [])
        rows = [{"server_seq": r[0], "canonical": r[1], "entry_hash": r[2], "prev_hash": r[3]}
                for r in sp.db.execute("SELECT server_seq, canonical, entry_hash, prev_hash FROM outbox ORDER BY server_seq")]
        self.assertEqual(len(rows), 500)
        self.assertTrue(chain.verify_server_chain("main-vps", rows)["ok"])


class ChainBreakMigrationStaticTests(unittest.TestCase):
    def test_002_only_relaxes_the_link_for_a_recorded_collector_event(self):
        sql = (SQL_DIR / "002_chain_break_ack.sql").read_text()
        self.assertNotRegex(sql, r"(?i)\bGRANT\b")
        self.assertIn("CREATE OR REPLACE FUNCTION audit.check_chain()", sql)
        self.assertIn("SECURITY DEFINER", sql)
        for needle in ("b.server_id = 'collector'", "b.action = 'integrity.chain_break'",
                       "b.actor_id = 'system:collector'", "{details,expected_prev_hash}",
                       "{details,actual_prev_hash}", "{details,entry_hash}", "{details,seq}",
                       "NEW.server_id = 'collector' OR prev IS NULL"):
            self.assertIn(needle, sql)
        base = (SQL_DIR / "001_nullaudit_schema.sql").read_text()
        for line in ("central chain mismatch", "entry_hash does not match canonical text", "central_hash mismatch",
                     "projected columns differ", "chain fields differ"):
            self.assertIn(line, sql)
            self.assertIn(line, base)
        rb = (SQL_DIR / "002_chain_break_ack_rollback.sql").read_text()
        self.assertNotIn("integrity.chain_break", rb)


def _pg_dsns():
    vals = {k: os.environ.get(f"NULLAUDIT_TEST_PG_DSN_{k}") for k in ("OWNER", "INGEST")}
    try:
        import psycopg  # noqa: F401
    except ImportError:
        return None
    return vals if all(vals.values()) else None


@unittest.skipUnless(_pg_dsns(), "no throwaway Postgres configured (NULLAUDIT_TEST_PG_DSN_*) or psycopg missing")
class LivePostgresChainBreakTests(unittest.TestCase):  # pragma: no cover - needs a throwaway Postgres
    """Against a THROWAWAY database with 001 + 002 applied: the DB guard refuses an
    unacknowledged link break and accepts it once the collector has recorded it."""

    def test_db_guard(self):
        import tempfile
        from nullaudit.collector.ingest import Collector
        from nullaudit.collector.store import PostgresStore
        d = _pg_dsns()
        owner = PostgresStore(d["OWNER"])
        store = PostgresStore(d["INGEST"])
        tag = os.urandom(3).hex()
        tmp = tempfile.TemporaryDirectory()
        keys_ = {s: SigningKey.generate() for s in ("collector", f"srv{tag}")}
        sid = f"srv{tag}"
        with owner.write() as cur:
            cur.execute("SET ROLE audit_owner")
            for s, k in keys_.items():
                cur.execute("INSERT INTO audit.servers(server_id, display_name, os_family, agent_pubkey, allowed_ips,"
                            " registered_by) VALUES (%s,%s,'linux',%s,'{}'::inet[],'test') ON CONFLICT DO NOTHING",
                            (s, s, keys_[s].public_bytes))
                cur.execute("INSERT INTO audit.server_status(server_id) VALUES (%s) ON CONFLICT DO NOTHING", (s,))
        existing = store.get_server("collector")
        ckey = keys_["collector"] if existing["agent_pubkey"] == keys_["collector"].public_bytes else None
        if ckey is None:
            self.skipTest("collector already enrolled with another key in this throwaway DB")
        col = Collector(store)
        internal = Agent({"server_id": "collector"}, ckey, spool=Spool(f"{tmp.name}/c.spool", "collector", ckey),
                         transport=LocalTransport(col, "collector"))
        col.internal = internal
        col.break_auth_dir = f"{tmp.name}/auth"
        col.break_auth_owner_uid = os.getuid()
        a = Agent({"server_id": sid}, keys_[sid], spool=Spool(f"{tmp.name}/a.spool", sid, keys_[sid]),
                  transport=LocalTransport(col, sid))
        for i in range(2):
            a.submit({"action": "job.started", "actor_id": "forge", "result": "ok"})
        a.ship_once()
        expected = a.spool.head()[1]
        b = _append_with_prev(a.spool, chain.server_genesis(sid), a.host())
        # The DB guard itself refuses the bad link even if Python checks are skipped.
        row = a.spool.pending(b["seq"], limit=1)
        import psycopg
        with self.assertRaises(psycopg.Error):
            col._acknowledged_break = lambda *x: True
            col.ingest_batch(store.get_server(sid), b["seq"], row)
        del col._acknowledged_break
        store.reconnect()
        breaks.write_authorization(col.break_auth_dir, sid, b["seq"], expected.hex(), chain.server_genesis(sid).hex(),
                                   b["entry_hash"].hex(), "throwaway db guard test", require_root=False)
        self.assertEqual(a.ship_once()["shipped"], 1)
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
