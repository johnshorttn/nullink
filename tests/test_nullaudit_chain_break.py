"""NullAudit: the 2026-12-12 spool race (seq linked to genesis) and the explicit, one-shot,
root-authorized, signed recovery for a known chain break (integrity.chain_break)."""
import json
import os
import stat
import threading
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nullaudit import chain
from nullaudit.agent.core import Agent, ReservedActionError, TransportError
from nullaudit.agent.spool import Spool, SpoolStateError
from nullaudit.canon import canonicalize
from nullaudit.cli import spool_break, verify_store
from nullaudit.collector import breaks
from nullaudit.collector.ingest import IngestError, LocalTransport
from nullaudit.collector.store import project
from nullaudit.event import normalize, now_utc, uuid7
from nullaudit.keys import SigningKey
from nullaudit.redact import Redactor
from tests.nullaudit_helpers import Env

SQL_DIR = Path(__file__).resolve().parent.parent / "nullaudit/sql"
REASON = "spool race on 2026-12-12 linked this entry to genesis"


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
        self.ckey = SigningKey.generate()
        self.store.register_server("collector", "collector", "linux", self.ckey.public_bytes, [])
        self.internal = Agent({"server_id": "collector", "hostname": "collector.test"}, self.ckey,
                              spool=Spool(str(self.dir / "collector.spool"), "collector", self.ckey),
                              transport=LocalTransport(self.collector, "collector"), roles=self.roles)
        self.internal.allow_reserved = True
        self.collector.internal = self.internal
        os.chmod(self.dir, 0o755)
        self.auth_dir = self.dir / "chain-breaks"
        self.collector.break_auth_dir = str(self.auth_dir)
        self.collector.break_auth_owner_uid = os.getuid()
        self.collector.break_auth_trusted_from = str(self.dir)

    @property
    def cpub(self):
        return self.ckey.public_bytes

    def close(self):
        self.internal.spool.db.close()
        super().close()


class BreakBase(unittest.TestCase):
    def setUp(self):
        self.env = BreakEnv()
        self.a = self.env.agent("main-vps")

    def tearDown(self):
        self.env.close()

    def _events(self, n, agent=None):
        for i in range(n):
            (agent or self.a).submit({"action": "job.started", "actor_id": "forge", "identity_source": "a2a_token",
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
                    entry=brk["entry"], reason=REASON)
        args.update(over)
        return breaks.write_authorization(self.env.auth_dir, args.pop("server_id"), args.pop("seq"),
                                          args.pop("expected"), args.pop("actual"), args.pop("entry"),
                                          args.pop("reason"), require_root=False, owner_uid=os.getuid(),
                                          trusted_from=self.env.dir, **args)

    def _break_events(self):
        return breaks.recorded_breaks(self.env.store.chain_break_rows("collector"), "collector", self.env.cpub)

    def _queued_acks(self):
        return [e for e in self.env.internal.spool.pending(1, limit=10000) if "integrity.chain_break" in e["canonical"]]

    def _verify(self, **kw):
        kw.setdefault("collector_pubkey", self.env.cpub)
        return verify_store(self.env.store, **kw)


class ChainBreakTests(BreakBase):
    def test_unrecorded_break_still_rejected(self):
        self._broken_spool()
        with self.assertRaises(TransportError) as cm:
            self.a.ship_once()
        self.assertEqual((cm.exception.status, cm.exception.body["error"]), (400, "broken_link_in_batch"))
        self.assertEqual(self.env.store.server_head("main-vps")[0], 3)
        self.assertEqual(self._break_events(), [])
        v = self._verify()
        self.assertTrue(v["ok"], v)
        self.assertEqual((v["acknowledged_breaks"], v["degraded"]), ([], False))

    def test_break_at_batch_start_rejected_without_authorization(self):
        brk = self._broken_spool()
        srv = self.env.store.get_server("main-vps")
        self.env.collector.ingest_batch(srv, 4, self.a.spool.pending(4, limit=1))
        res = self.a.ship_once()  # batch starts exactly at the break -> 409, nothing stored
        self.assertEqual((res["shipped"], self.a.state), (0, "prev_hash_mismatch"))
        self.assertEqual(self.env.store.server_head("main-vps")[0], 4)
        self._authorize(brk)
        self.assertEqual(self.a.ship_once()["shipped"], 3)

    def test_recorded_break_accepted_and_verify_reports_it(self):
        brk = self._broken_spool()
        auth = self._authorize(brk)
        self.assertEqual(self.a.ship_once()["shipped"], 4)
        self.assertEqual(self.a.spool.depth(), 0)
        recs = self._break_events()
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual((r["server_id"], r["seq"], r["expected_prev_hash"], r["actual_prev_hash"], r["entry_hash"],
                          r["auth_id"], r["signature"]),
                         ("main-vps", 5, brk["expected"], brk["actual"], brk["entry"], auth["auth_id"], "valid"))
        ev = self.env.store.get_event(ingest_seq=r["ack_ingest_seq"])
        self.assertEqual((ev["action"], ev["server_id"]), ("integrity.chain_break", "collector"))
        v = self._verify()
        self.assertTrue(v["ok"], v)
        self.assertTrue(v["degraded"])
        self.assertEqual(v["summary"], "chain ok, degraded but accounted for (1 acknowledged break)"
                         "; checkpoint unverified: no trusted checkpoint public key given")
        ab = v["acknowledged_breaks"][0]
        self.assertEqual((ab["server_id"], ab["seq"], ab["status"], ab["signature"]),
                         ("main-vps", 5, "degraded but accounted for", "valid"))
        self.assertLess(ab["ack_ingest_seq"], ab["target_ingest_seq"])
        self.assertEqual(v["acknowledged_not_ingested"], [])
        self.assertEqual(v["servers"]["main-vps"]["checked"], 7)
        self._events(3)
        self.assertEqual(self.a.ship_once()["shipped"], 3)
        self.assertEqual(len(self._break_events()), 1)
        self.assertTrue(self._verify()["ok"])

    def test_verify_fails_closed_without_trusted_collector_key(self):
        brk = self._broken_spool()
        self._authorize(brk)
        self.a.ship_once()
        v = verify_store(self.env.store)  # no trusted key
        self.assertFalse(v["ok"])
        self.assertEqual(v["servers"]["main-vps"]["broken_at"], 5)
        self.assertEqual(v["collector_key"], "missing")
        self.assertIn("no trusted collector public key", v["notes"][0])
        wrong = verify_store(self.env.store, collector_pubkey=SigningKey.generate().public_bytes)
        self.assertFalse(wrong["ok"])
        self.assertIn("bad signature", wrong["notes"][0])

    def test_verify_requires_ack_before_target(self):
        brk = self._broken_spool()
        self._authorize(brk)
        self.a.ship_once()
        b = self._break_events()[0]
        rows = [r for r in self.env.store.server_rows("main-vps")]
        for r in rows:
            r["ingest_seq"] = None  # unknown target position
        res = chain.verify_server_chain("main-vps", rows, acknowledged={5: b})
        self.assertFalse(res["ok"])
        late = dict(b, ack_ingest_seq=10 ** 9)
        rows2 = [dict(r, ingest_seq=100 + i) for i, r in enumerate(self.env.store.server_rows("main-vps"))]
        self.assertFalse(chain.verify_server_chain("main-vps", rows2, acknowledged={5: late})["ok"])
        self.assertFalse(chain.verify_server_chain("main-vps", rows2, acknowledged={5: dict(b, ack_ingest_seq=None)})["ok"])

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

    def test_authorization_replay_and_duplicate_auth_id_rejected(self):
        brk = self._broken_spool()
        auth = self._authorize(brk)
        self.a.ship_once()
        expected2 = self.a.spool.head()[1]
        b2 = _append_with_prev(self.a.spool, chain.server_genesis("main-vps"), self.a.host())
        doc = dict(auth, seq=b2["seq"], expected_prev_hash=expected2.hex(), entry_hash=b2["entry_hash"].hex())
        p = breaks.auth_path(self.env.auth_dir, "main-vps", b2["seq"])
        p.write_text(json.dumps(doc))
        os.chmod(p, 0o644)
        head = self.env.store.server_head("main-vps")[0]
        res = self.a.ship_once()  # spent auth_id (and present in two files) -> refused, nothing stored
        self.assertEqual((res["shipped"], self.a.state), (0, "prev_hash_mismatch"))
        self.assertEqual(self.env.store.server_head("main-vps")[0], head)
        self.assertEqual(len(self._break_events()), 1)
        self.assertIsNone(breaks.load_authorization(self.env.auth_dir, "main-vps", b2["seq"], owner_uid=os.getuid(),
                                                    trusted_from=self.env.dir))
        self.assertFalse(self.env.collector._acknowledged_break("main-vps", 5, bytes.fromhex(brk["expected"]),
                                                                bytes.fromhex("ab" * 32), bytes.fromhex(brk["entry"])))
        with self.assertRaises(FileExistsError):
            self._authorize(brk)

    def test_expired_future_or_bad_window_rejected(self):
        brk = self._broken_spool()
        now = datetime.now(timezone.utc)
        p = breaks.auth_path(self.env.auth_dir, "main-vps", 5)
        for when in (now - timedelta(hours=2), now + timedelta(hours=1)):
            self._authorize(brk, now=when)
            self.assertIsNone(breaks.load_authorization(self.env.auth_dir, "main-vps", 5, owner_uid=os.getuid(),
                                                        trusted_from=self.env.dir), when)
            p.unlink()
        doc = self._authorize(brk)
        bad = dict(doc, expires_at=breaks._ts(now + timedelta(days=3)))
        with self.assertRaises(breaks.AuthorizationError):
            breaks.validate_document(bad)
        with self.assertRaises(breaks.AuthorizationError):
            breaks.validate_document(dict(doc, reason="bad\x00reason here"))
        self.assertEqual(self._break_events(), [])

    def test_untrusted_file_or_path_rejected(self):
        brk = self._broken_spool()
        self._authorize(brk)
        p = breaks.auth_path(self.env.auth_dir, "main-vps", 5)
        load = lambda **kw: breaks.load_authorization(self.env.auth_dir, "main-vps", 5,  # noqa: E731
                                                      owner_uid=os.getuid(), trusted_from=self.env.dir, **kw)
        self.assertIsNotNone(load())
        os.chmod(p, 0o666)
        self.assertIsNone(load())
        os.chmod(p, 0o644)
        os.chmod(self.env.auth_dir, 0o777)
        self.assertIsNone(load())
        os.chmod(self.env.auth_dir, 0o755)
        real = self.env.dir / "real.json"
        os.rename(p, real)
        os.symlink(real, p)  # symlinked file: O_NOFOLLOW refuses
        self.assertIsNone(load())
        p.unlink()
        os.link(real, p)  # hard link: nlink != 1
        self.assertIsNone(load())
        os.unlink(real)
        self.assertIsNotNone(load())
        self.assertIsNone(breaks.load_authorization(self.env.auth_dir, "main-vps", 5, owner_uid=os.getuid() + 1,
                                                    trusted_from=self.env.dir) if os.getuid() != 0 else None)
        self.assertIsNone(breaks.load_authorization(self.env.auth_dir, "main-vps", 5, owner_uid=os.getuid(),
                                                    trusted_from="/nonexistent-root"))
        with self.assertRaises(TransportError):
            os.chmod(p, 0o666)
            self.a.ship_once()

    def test_reserved_action_refused_outside_the_collector(self):
        brk = self._broken_spool()
        other = self.env.agent("nullaxis")
        forged = {"action": "integrity.chain_break", "actor_id": "system:collector", "actor_kind": "system",
                  "identity_source": "agent", "result": "ok",
                  "details": {"server_id": "main-vps", "seq": 5, "expected_prev_hash": brk["expected"],
                              "actual_prev_hash": brk["actual"], "entry_hash": brk["entry"]}}
        for action in ("integrity.chain_break", " Integrity.Chain_Break "):
            with self.assertRaises(ReservedActionError):
                other.submit(dict(forged, action=action))
        # a hostile agent that skips the check is refused by the collector
        _append_with_prev(other.spool, chain.server_genesis("nullaxis"), other.host(), action="integrity.chain_break")
        with self.assertRaises(TransportError) as cm:
            other.ship_once()
        self.assertEqual(cm.exception.body["error"], "reserved_action")
        with self.assertRaises(TransportError):
            self.a.ship_once()
        self.assertEqual(self._break_events(), [])

    def test_reserved_action_is_checked_after_normalization(self):
        agent = self.env.agent("nullaxis")
        for action in ("integrity.chain break", "integrity.chain/break", " Integrity.Chain\t!Break\n", "integrity.chain\u00e9break"):
            with self.subTest(action=action), self.assertRaises(ReservedActionError):
                agent.submit({"action": action, "actor_id": "morc"}, submitter_uid=1001)
        self.assertEqual(agent.spool.depth(), 0)
        # shipping still works, and near misses are not reserved
        agent.submit({"action": "integrity.chain_break_seen", "actor_id": "morc"})
        self.assertEqual(agent.ship_once()["shipped"], 1)

    def test_forged_unsigned_ack_inserted_directly_is_not_honoured(self):
        """What the DB role could do before 003: insert a collector-labeled ack with no valid signature."""
        brk = self._broken_spool()
        cseq, chash = self.env.store.server_head("collector")
        core = {"v": 1, "event_id": str(uuid.uuid4()), "server_id": "collector", "server_seq": cseq + 1,
                "prev_hash": chash.hex(), "action": "integrity.chain_break", "actor_id": "system:collector",
                "actor_kind": "system", "actor_role": "system", "identity_source": "agent", "result": "ok",
                "category": "audit_meta", "ts_utc": now_utc(),
                "details": {"server_id": "main-vps", "seq": 5, "expected_prev_hash": brk["expected"],
                            "actual_prev_hash": brk["actual"], "entry_hash": brk["entry"],
                            "auth_id": str(uuid.uuid4()), "reason": "forged by the db role"}}
        can = canonicalize(core)
        row = project(core, integrity="chained", ts_received=now_utc())
        row.update(canonical=can, entry_hash=chain.entry_hash(can), prev_hash=chash, source_sig=os.urandom(64))
        self.env.store.append([row], now_utc())
        self.assertEqual(self._break_events(), [])
        with self.assertRaises(TransportError):  # the collector does not trust it either
            self.a.ship_once()
        v = self._verify()
        self.assertFalse(v["ok"])
        self.assertEqual(v["servers"]["collector"]["reason"], "bad source signature")

    def test_spool_break_reads_the_link(self):
        brk = self._broken_spool()
        self.assertEqual(spool_break(self.a.spool.path, 5), {"expected_prev_hash": brk["expected"],
                                                             "actual_prev_hash": brk["actual"],
                                                             "entry_hash": brk["entry"]})

    def test_write_authorization_is_root_only_and_validates(self):
        brk = self._broken_spool()
        if os.geteuid() != 0:
            with self.assertRaises(breaks.AuthorizationError):
                breaks.write_authorization(self.env.auth_dir, "main-vps", 5, brk["expected"], brk["actual"],
                                           brk["entry"], REASON)
        for bad in ({"actual": brk["expected"]}, {"reason": "short"}, {"server_id": "collector"}):
            with self.assertRaises(breaks.AuthorizationError):
                self._authorize(brk, **bad)
        doc = self._authorize(brk)
        self.assertEqual(stat.S_IMODE(os.stat(breaks.auth_path(self.env.auth_dir, "main-vps", 5)).st_mode), 0o644)
        self.assertEqual(str(uuid.UUID(doc["auth_id"])), doc["auth_id"])

    def test_record_authority_builds_safe_psql_call(self):
        brk = self._broken_spool()
        doc = self._authorize(brk, reason="it's a 'quoted' reason; DROP TABLE x")
        calls = []
        breaks.record_authority(doc, runner=lambda cmd, **kw: calls.append((cmd, kw)))
        cmd, kw = calls[0]
        self.assertEqual(cmd[:5], ["runuser", "-u", "postgres", "--", "psql"])
        self.assertIn(f"reason={doc['reason']}", cmd)
        self.assertIn(":'reason'", kw["input"])
        self.assertNotIn("DROP TABLE", kw["input"])


class CrashAndConcurrencyTests(BreakBase):
    def test_crash_between_ack_and_target_insert(self):
        brk = self._broken_spool()
        self._authorize(brk)
        store = self.env.store
        real = store.append
        state = {"n": 0}

        def flaky(rows, ts, tagger=None):
            if rows and rows[0]["server_id"] == "main-vps" and state["n"] == 0:
                state["n"] += 1
                raise OSError("injected crash after the acknowledgment")
            return real(rows, ts, tagger=tagger)
        store.append = flaky
        with self.assertRaises(Exception):
            self.a.ship_once()
        store.append = real
        self.assertEqual(len(self._break_events()), 1)
        v = self._verify()
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["acknowledged_not_ingested"][0]["status"], "acknowledged but not yet ingested")
        self.assertIn("1 acknowledged but not yet ingested", v["summary"])
        self.assertEqual(self.a.ship_once()["shipped"], 4)
        self.assertEqual(len(self._break_events()), 1)
        v = self._verify()
        self.assertEqual((v["ok"], len(v["acknowledged_breaks"]), v["acknowledged_not_ingested"]), (True, 1, []))

    def test_crash_after_ack_written_before_it_ships(self):
        brk = self._broken_spool()
        self._authorize(brk)
        internal = self.env.internal
        real = internal.ship_once
        internal.ship_once = lambda *a, **k: (_ for _ in ()).throw(ConnectionError("injected"))
        with self.assertRaises(TransportError):
            self.a.ship_once()
        self.assertEqual(len(self._queued_acks()), 1)
        self.assertEqual(self._break_events(), [])
        internal.ship_once = real
        self.assertEqual(self.a.ship_once()["shipped"], 4)
        self.assertEqual(len(self._break_events()), 1)
        n = sum(1 for r in self.env.store.chain_break_rows("collector"))
        self.assertEqual(n, 1)  # never written twice

    def test_concurrent_ingest_records_one_ack(self):
        self._broken_spool()
        brk = {"seq": 5}
        rows = spool_break(self.a.spool.path, 5)
        self._authorize({"seq": 5, "expected": rows["expected_prev_hash"], "actual": rows["actual_prev_hash"],
                         "entry": rows["entry_hash"]})
        srv = self.env.store.get_server("main-vps")
        batch = self.a.spool.pending(4)
        errs = []

        def go():
            try:
                self.env.collector.ingest_batch(srv, 4, batch)
            except IngestError as exc:
                errs.append(exc.body)
        ts = [threading.Thread(target=go) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(list(self.env.store.chain_break_rows("collector"))), 1)
        self.assertEqual(self.env.store.server_head("main-vps")[0], 7)
        self.assertTrue(self._verify()["ok"], brk)

    def test_concurrent_append_ship_ack_prune(self):
        brk = self._broken_spool()
        self._authorize(brk)
        self.a.spool.keep_acked_days = 0
        stop, errs = threading.Event(), []

        def submitter():
            for i in range(150):
                try:
                    self._events(1)
                except Exception as exc:  # pragma: no cover
                    errs.append(("submit", type(exc).__name__))

        def loop(fn, name):
            while not stop.is_set():
                try:
                    fn()
                except TransportError:
                    pass
                except Exception as exc:  # pragma: no cover
                    errs.append((name, type(exc).__name__))
        threads = [threading.Thread(target=submitter) for _ in range(2)]
        threads += [threading.Thread(target=loop, args=(self.a.ship_once, "ship")),
                    threading.Thread(target=loop, args=(self.a.spool.prune_acked, "prune")),
                    threading.Thread(target=loop, args=(self.a.spool.state, "state"))]
        for t in threads:
            t.start()
        for t in threads[:2]:
            t.join()
        stop.set()
        for t in threads[2:]:
            t.join()
        self.assertEqual(errs, [])
        while self.a.spool.depth():
            self.a.ship_once()
        self.assertEqual(self.env.store.server_head("main-vps")[0], 307)
        self.assertEqual(len(self._break_events()), 1)
        v = self._verify()
        self.assertTrue(v["ok"], v["summary"])
        self.assertEqual(v["servers"]["main-vps"]["checked"], 307)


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

    def _rows(self):
        return [{"server_seq": r[0], "canonical": r[1], "entry_hash": r[2], "prev_hash": r[3]} for r in
                self.a.spool.db.execute("SELECT server_seq, canonical, entry_hash, prev_hash FROM outbox ORDER BY server_seq")]

    def test_empty_head_read_fails_closed_instead_of_linking_genesis(self):
        for i in range(3):
            self._submit(i)
        sp = self.a.spool
        real_get = sp._get
        sp._get = lambda k, default=None: None if k == "last_hash" else real_get(k, default)
        with self.assertRaises(SpoolStateError):
            self._submit(9)
        sp._get = real_get
        self.assertEqual([r["server_seq"] for r in self._rows()], [1, 2, 3])
        self._submit(4)
        self.assertTrue(chain.verify_server_chain("main-vps", self._rows())["ok"])

    def test_state_disagreeing_with_outbox_fails_closed(self):
        self._submit(1)
        self._submit(2)
        self.a.spool._set("last_hash", "00" * 32)
        with self.assertRaises(SpoolStateError):
            self._submit(3)
        self.assertEqual(len(self._rows()), 2)

    def test_empty_outbox_with_recorded_head_fails_closed(self):
        self._submit(1)
        self._submit(2)
        self.a.spool.db.execute("DELETE FROM outbox")  # rows removed outside the agent
        with self.assertRaises(SpoolStateError):
            self._submit(3)
        with self.assertRaises(SpoolStateError):
            self.a.spool.head()
        fresh = Spool(":memory:", "fresh", SigningKey.generate())  # a never-used spool still starts at genesis
        self.assertEqual(fresh.head(), (0, chain.server_genesis("fresh")))

    def test_injected_commit_failure_rolls_back_and_keeps_the_chain(self):
        self._submit(1)
        sp = self.a.spool
        real_set = sp._set

        def boom(k, v):
            if k == "last_hash":
                raise OSError("injected failure before commit")
            return real_set(k, v)
        sp._set = boom
        with self.assertRaises(OSError):
            self._submit(2)
        sp._set = real_set
        self.assertEqual(len(self._rows()), 1)
        self._submit(3)
        self.assertTrue(chain.verify_server_chain("main-vps", self._rows())["ok"])

    def test_every_connection_use_holds_the_lock(self):
        sp = self.a.spool
        real_db = sp.db
        lock = sp._lock
        bad = []

        class Guard:
            def __getattr__(self, name):
                attr = getattr(real_db, name)
                if callable(attr):
                    def wrapped(*a, **k):
                        if not lock._is_owned():
                            bad.append(name)
                        return attr(*a, **k)
                    return wrapped
                return attr
        sp.db = Guard()
        self._submit(1)
        sp.pending(1)
        sp.mark_acked(1)
        sp.prune_acked()
        sp.state()
        sp.depth()
        sp.size_bytes()
        sp.last_acked()
        sp.close()
        self.assertEqual(bad, [])
        sp.db = real_db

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
                    sp.mark_acked(1)
                    sp.prune_acked()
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
        rows = self._rows()
        self.assertEqual(len(rows), 500)
        self.assertTrue(chain.verify_server_chain("main-vps", rows)["ok"])

    def tearDown_close(self):
        pass


class ChainBreakMigrationStaticTests(unittest.TestCase):
    def test_003_requires_a_root_authority_and_changes_no_grants(self):
        sql = (SQL_DIR / "003_chain_break_authority.sql").read_text()
        self.assertNotRegex(sql, r"(?i)\bGRANT\b")
        self.assertIn("REVOKE ALL ON audit.chain_break_authorizations FROM PUBLIC", sql)
        self.assertIn("CREATE OR REPLACE FUNCTION audit.check_chain()", sql)
        self.assertIn("SECURITY DEFINER", sql)
        for needle in ("IF NEW.action = 'integrity.chain_break' THEN", "NEW.server_id <> 'collector'",
                       "FROM audit.chain_break_authorizations a", "unauthorized or duplicate chain_break acknowledgment",
                       "a.entry_hash = NEW.entry_hash", "a.actual_prev_hash = NEW.prev_hash",
                       "chain_break_authorizations_no_mut", "chain_break_authorizations_no_trunc"):
            self.assertIn(needle, sql)
        base = (SQL_DIR / "001_nullaudit_schema.sql").read_text()
        for line in ("central chain mismatch", "entry_hash does not match canonical text", "central_hash mismatch",
                     "projected columns differ", "chain fields differ"):
            self.assertIn(line, sql)
            self.assertIn(line, base)
        rb = (SQL_DIR / "003_chain_break_authority_rollback.sql").read_text()
        self.assertNotIn("chain_break_authorizations a", rb)
        self.assertNotIn("DROP TABLE", rb)


def _pg_dsns():
    vals = {k: os.environ.get(f"NULLAUDIT_TEST_PG_DSN_{k}") for k in ("OWNER", "INGEST")}
    try:
        import psycopg  # noqa: F401
    except ImportError:
        return None
    return vals if all(vals.values()) else None


@unittest.skipUnless(_pg_dsns(), "no throwaway Postgres configured (NULLAUDIT_TEST_PG_DSN_*) or psycopg missing")
class LivePostgresChainBreakTests(unittest.TestCase):  # pragma: no cover - needs a throwaway Postgres
    """Against a THROWAWAY database with 001 + 002 + 003 applied and no collector enrolled yet."""

    def test_db_guard_forgery_and_authorized_break(self):
        import tempfile

        import psycopg
        from nullaudit.collector.ingest import Collector
        from nullaudit.collector.store import PostgresStore
        d = _pg_dsns()
        store = PostgresStore(d["INGEST"])
        if store.get_server("collector"):
            self.skipTest("collector already enrolled in this database")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chmod(tmp.name, 0o755)
        sid = f"srv{os.urandom(3).hex()}"
        skey, ckey = SigningKey.generate(), SigningKey.generate()
        with psycopg.connect(d["OWNER"], autocommit=True) as c:
            c.execute("SET ROLE audit_owner")
            for s_, k in (("collector", ckey), (sid, skey)):
                c.execute("INSERT INTO audit.servers(server_id, display_name, os_family, agent_pubkey, allowed_ips,"
                          " registered_by) VALUES (%s,%s,'linux',%s,'{}'::inet[],'test')", (s_, s_, k.public_bytes))
                c.execute("INSERT INTO audit.server_status(server_id) VALUES (%s) ON CONFLICT DO NOTHING", (s_,))
        col = Collector(store)
        internal = Agent({"server_id": "collector", "hostname": "c"}, ckey,
                         spool=Spool(f"{tmp.name}/c.spool", "collector", ckey), transport=LocalTransport(col, "collector"))
        internal.allow_reserved = True
        col.internal = internal
        col.break_auth_dir = f"{tmp.name}/auth"
        col.break_auth_owner_uid = os.getuid()
        col.break_auth_trusted_from = tmp.name
        a = Agent({"server_id": sid, "hostname": "s"}, skey, spool=Spool(f"{tmp.name}/a.spool", sid, skey),
                  transport=LocalTransport(col, sid))
        for _ in range(2):
            a.submit({"action": "job.started", "actor_id": "forge", "identity_source": "a2a_token", "result": "ok"})
        a.ship_once()
        expected = a.spool.head()[1]
        b = _append_with_prev(a.spool, chain.server_genesis(sid), a.host())
        args = (col.break_auth_dir, sid, b["seq"], expected.hex(), chain.server_genesis(sid).hex(), b["entry_hash"].hex(),
                "throwaway db guard test")
        # 1. the ingest role cannot write the authority table
        with self.assertRaises(psycopg.Error):
            with psycopg.connect(d["INGEST"], autocommit=True) as c:
                c.execute("INSERT INTO audit.chain_break_authorizations(auth_id, server_id, server_seq,"
                          " expected_prev_hash, actual_prev_hash, entry_hash, reason, authorized_by)"
                          " VALUES (gen_random_uuid(), %s, 3, %s, %s, %s, 'forged authority', 'x')",
                          (sid, os.urandom(32), os.urandom(32), os.urandom(32)))
        # 2. file present but no DB authority row: the DB refuses even the collector's own signed ack
        doc = breaks.write_authorization(*args, require_root=False, owner_uid=os.getuid(), trusted_from=tmp.name)
        self.assertEqual(a.ship_once()["shipped"], 0)  # break at batch start -> 409, nothing stored
        self.assertEqual(store.server_head(sid)[0], 2)
        self.assertEqual(store.server_head("collector")[0], 0)
        # 3. root records the authority row; the queued ack ships, then the broken entry
        breaks.record_authority(doc, owner_dsn=d["OWNER"])
        self.assertEqual(a.ship_once()["shipped"], 1)
        self.assertEqual(store.server_head(sid)[0], 3)
        recs = breaks.recorded_breaks(store.chain_break_rows("collector"), "collector", ckey.public_bytes)
        self.assertEqual([(r["server_id"], r["seq"], r["auth_id"]) for r in recs], [(sid, 3, doc["auth_id"])])
        # 4. a second ack for the same break is refused by the DB
        with self.assertRaises(Exception):
            internal.submit({"action": "integrity.chain_break", "actor_id": "system:collector", "actor_kind": "system",
                             "identity_source": "agent", "result": "ok", "category": "audit_meta",
                             "details": breaks.break_details(doc)})
            internal.ship_once()
        v = verify_store(store, collector_pubkey=ckey.public_bytes)
        self.assertEqual(v["servers"][sid]["ok"], True, v["servers"][sid])
        self.assertEqual(len(v["acknowledged_breaks"]), 1)
