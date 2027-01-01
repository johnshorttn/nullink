"""Postgres layer. Static checks of the migration always run. Live role-permission tests run
only when NULLAUDIT_TEST_PG_DSN_{OWNER,INGEST,READER} point at a THROWAWAY database with the
migration applied and psycopg is importable; otherwise they are skipped (never against prod)."""
import hashlib
import os
import re
import unittest
from pathlib import Path

from nullaudit import chain

SQL = (Path(__file__).resolve().parent.parent / "nullaudit/sql/001_nullaudit_schema.sql").read_text()
ROLES_SQL = (Path(__file__).resolve().parent.parent / "nullaudit/sql/000_create_database_and_roles.sql").read_text()


class MigrationStaticTests(unittest.TestCase):
    def test_no_mutating_grants_on_evidence(self):
        for m in re.finditer(r"GRANT\s+([^;]+?)\s+ON\s+([^;]+?)\s+TO\s+([^;]+);", SQL, re.I | re.S):
            privs, objs = m.group(1).upper(), m.group(2)
            if any(t in objs for t in ("audit.events", "audit.servers", "audit.checkpoints", "audit.server_facts",
                                       "audit.checkpoint_witnesses", "audit.legacy_sources", "audit.chain_head")):
                self.assertNotRegex(privs, r"\b(UPDATE|DELETE|TRUNCATE|ALL)\b", m.group(0))
        self.assertNotRegex(SQL, r"(?i)GRANT\s+ALL")

    def test_triggers_and_guard_present(self):
        for t in ("events", "servers", "server_facts", "checkpoints", "checkpoint_witnesses", "legacy_sources"):
            self.assertIn(f"'{t}'", SQL)
        self.assertIn("BEFORE UPDATE OR DELETE ON audit.%I", SQL)
        self.assertIn("BEFORE TRUNCATE ON audit.%I", SQL)
        self.assertIn("CREATE TRIGGER events_chain BEFORE INSERT ON audit.events", SQL)
        self.assertIn("SECURITY DEFINER", SQL)
        self.assertIn("default_transaction_read_only = on", SQL)

    def test_hash_constants_match_python(self):
        self.assertIn(chain.ENTRY_PREFIX.hex(), SQL)
        self.assertIn(chain.CENTRAL_PREFIX.hex(), SQL)
        self.assertIn(chain.SERVER_GENESIS_PREFIX.hex(), SQL)
        self.assertIn(chain.CENTRAL_GENESIS.hex(), SQL)
        self.assertEqual(chain.CENTRAL_GENESIS, hashlib.sha256(b"nullaudit/central-genesis/v1").digest())

    def test_004_compares_every_projected_column(self):
        from nullaudit.collector.store import EVENT_COLS
        sql = (Path(__file__).resolve().parent.parent / "nullaudit/sql/004_projected_columns_guard.sql").read_text()
        self.assertNotRegex(sql, r"(?i)\bGRANT\b")
        self.assertIn("CREATE TRIGGER events_columns BEFORE INSERT ON audit.events", sql)
        # checked by audit.check_chain(), or not derivable from the canonical text
        elsewhere = {"ingest_seq", "event_id", "server_seq", "prev_hash", "entry_hash", "central_prev_hash", "central_hash",
                     "central_meta", "canonical", "source_sig", "clock_skew_ms"}
        self.assertEqual(set(re.findall(r"THEN '(\w+)' END", sql)), set(EVENT_COLS) - elsewhere)

    def test_no_passwords_in_sql(self):
        self.assertNotRegex(ROLES_SQL + SQL, r"(?i)PASSWORD\s+'")
        self.assertIn("audit_reader", ROLES_SQL)
        self.assertIn("audit_ingest", ROLES_SQL)


def _dsns():
    keys = ("OWNER", "INGEST", "READER")
    vals = {k: os.environ.get(f"NULLAUDIT_TEST_PG_DSN_{k}") for k in keys}
    try:
        import psycopg  # noqa: F401
    except ImportError:
        return None
    return vals if all(vals.values()) else None


@unittest.skipUnless(_dsns(), "no throwaway Postgres configured (NULLAUDIT_TEST_PG_DSN_*) or psycopg missing")
class LivePostgresRoleTests(unittest.TestCase):  # pragma: no cover - needs a throwaway Postgres
    def test_roles(self):
        import psycopg
        from nullaudit.collector.ingest import Collector, LocalTransport
        from nullaudit.collector.store import PostgresStore
        from nullaudit.agent.core import Agent
        from nullaudit.agent.spool import Spool
        from nullaudit.keys import SigningKey
        d = _dsns()
        owner = PostgresStore(d["OWNER"])
        key = SigningKey.generate()
        sid = "pgtest-" + os.urandom(3).hex()
        owner.register_server(sid, sid, "linux", key.public_bytes, [])
        ingest = PostgresStore(d["INGEST"])
        col = Collector(ingest)
        a = Agent({"server_id": sid}, key, spool=Spool(":memory:", sid, key), transport=LocalTransport(col, sid))
        a.submit({"action": "job.started", "actor_id": "forge"})
        self.assertEqual(a.ship_once()["shipped"], 1)
        # 004: the ingest role cannot insert a validly signed entry with a forged column
        insert = ingest._insert_event
        ingest._insert_event = lambda cur, row: insert(cur, {**row, "summary": "forged"})
        a.submit({"action": "job.finished", "actor_id": "forge", "summary": "real"})
        with self.assertRaises(psycopg.Error):
            a.ship_once()
        ingest._insert_event = insert
        # jsonb refuses NUL: one such entry would block every later one from this server
        a.submit({"action": "job.started", "actor_id": "forge", "tags": ["a\x00b"], "native": {"hash": "c\x00d"},
                  "source": "s\x00t", "details": {"k\x00ey": "v\x00", "sur\ud800": "x\udfff"}})
        self.assertEqual(a.ship_once()["shipped"], 1)
        with psycopg.connect(d["INGEST"]) as c:
            for stmt in ("UPDATE audit.events SET summary='x'", "DELETE FROM audit.events",
                         "TRUNCATE audit.events", "UPDATE audit.chain_head SET last_seq=0"):
                with self.assertRaises(psycopg.Error, msg=stmt):
                    c.execute(stmt)
                c.rollback()
        with psycopg.connect(d["READER"]) as c:
            self.assertGreaterEqual(c.execute("SELECT count(*) FROM audit.events").fetchone()[0], 1)
            with self.assertRaises(psycopg.Error):
                c.execute("INSERT INTO viewer.saved_views(owner,name,filter) VALUES('x','y','{}')")
            c.rollback()
        with psycopg.connect(d["OWNER"]) as c:  # even the owner path hits the triggers
            with self.assertRaises(psycopg.Error):
                c.execute("DELETE FROM audit.events")


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class _Cursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = [("server_id",), ("display_name",), ("os_family",), ("agent_pubkey",),
                            ("allowed_ips",), ("machine_id",)]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.conn.executes += 1
        if self.conn.execute_error is not None:
            raise self.conn.execute_error

    def fetchall(self):
        return list(self.conn.rows)

    def fetchone(self):
        rows = self.fetchall()
        return rows[0] if rows else None


class _Conn:
    def __init__(self):
        self.closed = False
        self.broken = False
        self.execute_error = None
        self.commits = 0
        self.executes = 0
        self.rows = [("main-vps", "main-vps", "linux", b"\x11" * 32, ["127.0.0.1"], "mid")]

    def cursor(self):
        if self.closed:
            import psycopg
            raise psycopg.OperationalError("the connection is closed")
        return _Cursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        return None

    def close(self):
        self.closed = True


class _Harness:
    def __init__(self):
        self.clock = _Clock()
        self.conns = []
        self.fail_remaining = 0

    def connect(self):
        if self.fail_remaining:
            self.fail_remaining -= 1
            import psycopg
            raise psycopg.OperationalError("connection refused")
        conn = _Conn()
        self.conns.append(conn)
        return conn

    def store(self):
        from nullaudit.collector.store import PostgresStore
        return PostgresStore("postgresql://unused", connect=self.connect, monotonic=self.clock)


try:
    import psycopg as _psycopg
except ImportError:
    _psycopg = None


@unittest.skipUnless(_psycopg, "psycopg not installed")
class PostgresReconnectTests(unittest.TestCase):
    def test_driver_errors_are_connection_failures_and_sqlite_is_not(self):
        import sqlite3

        import psycopg

        from nullaudit.collector.store import backoff_delay, is_connection_error

        self.assertTrue(is_connection_error(psycopg.OperationalError("the connection is closed")))
        self.assertTrue(is_connection_error(psycopg.InterfaceError("the connection is closed")))
        self.assertTrue(is_connection_error(psycopg.errors.AdminShutdown("terminating connection")))
        self.assertFalse(is_connection_error(sqlite3.OperationalError("database is locked")))
        self.assertEqual([backoff_delay(i, 1.0, 60.0) for i in range(1, 8)], [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0])

    def test_closed_connection_reconnects_and_reads_again(self):
        h = _Harness()
        store = h.store()
        store.conn.close()
        self.assertEqual(store.get_server("main-vps")["server_id"], "main-vps")
        self.assertEqual(len(h.conns), 2)
        self.assertFalse(store.conn.closed)
        store.conn.closed = False
        store.conn.broken = True
        self.assertEqual(store.get_server("main-vps")["server_id"], "main-vps")
        self.assertEqual(len(h.conns), 3)

    def test_backoff_logs_loss_once_and_recovery_once(self):
        import psycopg

        from nullaudit.collector.store import StoreUnavailable

        h = _Harness()
        store = h.store()
        h.fail_remaining = 2
        store.conn.close()
        with self.assertLogs("nullaudit.store", level="INFO") as cm:
            with self.assertRaises(StoreUnavailable) as first:
                store.get_server("main-vps")
            self.assertAlmostEqual(first.exception.retry_after, 1.0)
            h.clock.now = 0.4
            with self.assertRaises(StoreUnavailable):
                store.get_server("main-vps")
            self.assertEqual(h.fail_remaining, 1)
            self.assertEqual(len(h.conns), 1)
            h.clock.now = 1.0
            with self.assertRaises(StoreUnavailable) as second:
                store.get_server("main-vps")
            self.assertAlmostEqual(second.exception.retry_after, 2.0)
            self.assertEqual(h.fail_remaining, 0)
            h.clock.now = 2.5
            with self.assertRaises(StoreUnavailable):
                store.get_server("main-vps")
            self.assertEqual(len(h.conns), 1)
            h.clock.now = 3.0
            self.assertEqual(store.get_server("main-vps")["server_id"], "main-vps")
        self.assertEqual(len(h.conns), 2)
        lost = [m for m in cm.output if "connection lost" in m]
        restored = [m for m in cm.output if "connection restored" in m]
        self.assertEqual(lost, ["ERROR:nullaudit.store:postgres connection lost (OperationalError); reconnecting"])
        self.assertEqual(restored, ["INFO:nullaudit.store:postgres connection restored"])
        # A repeat report during the wait must not step the backoff again.
        h2 = _Harness()
        store2 = h2.store()
        store2.conn.close()
        h2.fail_remaining = 5
        store2.reconnect(psycopg.OperationalError("the connection is closed"))
        failures, nxt = store2._failures, store2._next_try
        for _ in range(10):
            store2.reconnect(psycopg.OperationalError("the connection is closed"))
        self.assertEqual(store2._failures, failures)
        self.assertEqual(store2._next_try, nxt)
        self.assertEqual(h2.fail_remaining, 5)

    def test_failed_write_is_not_retried_or_committed(self):
        import psycopg

        from nullaudit.collector.store import StoreUnavailable

        h = _Harness()
        store = h.store()
        store.conn.execute_error = psycopg.OperationalError("the connection is closed")
        with self.assertRaises(StoreUnavailable):
            with store.write() as cur:
                cur.execute("INSERT INTO audit.events VALUES (1)")
        self.assertEqual(h.conns[0].commits, 0)
        self.assertEqual(h.conns[0].executes, 1)
        h.clock.now = 1.0
        with store.write() as cur:
            cur.execute("INSERT INTO audit.events VALUES (1)")
        self.assertEqual(h.conns[1].commits, 1)
        self.assertEqual(h.conns[1].executes, 1)

    def test_startup_failure_still_raises(self):
        import psycopg

        from nullaudit.collector.store import PostgresStore

        def connect():
            raise psycopg.OperationalError("connection refused")

        with self.assertRaises(psycopg.OperationalError):
            PostgresStore("postgresql://unused", connect=connect)

    def test_interface_error_on_read_is_unavailable(self):
        import psycopg

        from nullaudit.collector.store import StoreUnavailable

        h = _Harness()
        store = h.store()
        store.conn.execute_error = psycopg.InterfaceError("the connection is closed")
        with self.assertRaises(StoreUnavailable):
            store.get_server("main-vps")
        self.assertIsNone(store.conn)


@unittest.skipUnless(_dsns(), "no throwaway Postgres configured (NULLAUDIT_TEST_PG_DSN_*) or psycopg missing")
class LivePostgresReconnectTests(unittest.TestCase):
    def test_statement_timeout_keeps_the_session(self):
        from nullaudit.collector.store import PostgresStore, is_query_failure

        store = PostgresStore(_dsns()["READER"])
        try:
            conn = store.conn
            conn.execute("SET statement_timeout = '50ms'")
            conn.commit()
            with self.assertRaises(Exception) as cm:
                store._fetchall("SELECT pg_sleep(2)")
            self.assertTrue(is_query_failure(cm.exception), repr(cm.exception))
            self.assertIs(store.conn, conn)
            self.assertEqual(store._fetchone("SELECT 1 AS x"), {"x": 1})
        finally:
            store.conn.close()

    def test_closed_and_terminated_connection_resumes_without_duplicating(self):
        import time

        import psycopg

        from nullaudit.agent.core import Agent
        from nullaudit.agent.spool import Spool
        from nullaudit.collector.ingest import Collector, LocalTransport
        from nullaudit.collector.store import PostgresStore, StoreUnavailable
        from nullaudit.keys import SigningKey

        d = _dsns()
        owner = PostgresStore(d["OWNER"])
        ingest = None
        agent = None
        try:
            key = SigningKey.generate()
            sid = "pgtest-" + os.urandom(3).hex()
            owner.register_server(sid, sid, "linux", key.public_bytes, [])
            ingest = PostgresStore(d["INGEST"])
            col = Collector(ingest)
            agent = Agent({"server_id": sid}, key, spool=Spool(":memory:", sid, key), transport=LocalTransport(col, sid))
            agent.submit({"action": "job.started", "actor_id": "forge"})
            self.assertEqual(agent.ship_once()["shipped"], 1)
            ingest.conn.close()
            agent.submit({"action": "job.finished", "actor_id": "forge"})
            self.assertEqual(agent.ship_once()["shipped"], 1)
            with ingest.conn.cursor() as cur:
                cur.execute("SELECT pg_backend_pid()")
                pid = cur.fetchone()[0]
            ingest.conn.rollback()
            with psycopg.connect(d["INGEST"]) as c:
                c.execute("SELECT pg_terminate_backend(%s)", (pid,))
            agent.submit({"action": "job.cancelled", "actor_id": "forge"})
            with self.assertRaises(StoreUnavailable):
                agent.ship_once()
            self.assertEqual(agent.spool.depth(), 1)
            time.sleep(ingest.retry_after() + 0.1)
            self.assertEqual(agent.ship_once()["shipped"], 1)
            self.assertEqual(agent.ship_once()["shipped"], 0)
            with psycopg.connect(d["READER"]) as c:
                n = c.execute("SELECT count(*) FROM audit.events WHERE server_id = %s", (sid,)).fetchone()[0]
            self.assertEqual(n, 3)
        finally:
            if ingest is not None and ingest.conn is not None:
                ingest.conn.close()
            if owner.conn is not None:
                owner.conn.close()
            if agent is not None:
                agent.spool.db.close()


if __name__ == "__main__":
    unittest.main()
