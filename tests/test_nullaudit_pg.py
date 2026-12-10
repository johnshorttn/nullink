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


if __name__ == "__main__":
    unittest.main()
