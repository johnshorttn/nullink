"""Postgres-only: the production SQL files (database, least-privilege roles, grants) applied to a scratch
cluster, then the service role is shown to be unable to rewrite history or reach past its grants.
Runs only when JOBQ_TEST_PG_DSN points at a disposable cluster where the DSN user is a superuser."""
import os
import unittest

from .helpers import PG_DSN

SQL = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "nullink_jobq")


def _dsn(**kw):
    import psycopg.conninfo as ci
    d = ci.conninfo_to_dict(PG_DSN)
    d.update(kw)
    return ci.make_conninfo(**d)


@unittest.skipUnless(PG_DSN, "set JOBQ_TEST_PG_DSN to a disposable Postgres cluster")
class ProductionGrantsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        with psycopg.connect(PG_DSN, autocommit=True) as c:
            if not c.execute("SELECT rolsuper FROM pg_roles WHERE rolname=current_user").fetchone()[0]:
                raise unittest.SkipTest("needs a superuser on a scratch cluster")
            c.execute("DROP DATABASE IF EXISTS nullink_jobq")
            for r in ('"nullink-jobq"', "jobq_reader", "jobq_owner"):
                c.execute(f"DROP ROLE IF EXISTS {r}")
            text = open(os.path.join(SQL, "sql", "000_create_database_and_roles.sql")).read()
            body = "\n".join(l.split("--")[0] for l in text.splitlines())
            for stmt in body.split(";"):            # CREATE DATABASE cannot share a transaction (psql runs them one by one)
                if stmt.strip():
                    c.execute(stmt)
        with psycopg.connect(_dsn(dbname="nullink_jobq"), autocommit=True) as c:
            c.execute("SET ROLE jobq_owner")
            c.execute(open(os.path.join(SQL, "schema_pg.sql")).read())
            c.execute("RESET ROLE")
            c.execute(open(os.path.join(SQL, "sql", "001_grants.sql")).read())
        cls.app = _dsn(dbname="nullink_jobq", user="nullink-jobq")

    @classmethod
    def tearDownClass(cls):
        with cls.psycopg.connect(PG_DSN, autocommit=True) as c:
            c.execute("DROP DATABASE IF EXISTS nullink_jobq WITH (FORCE)")
            for r in ('"nullink-jobq"', "jobq_reader", "jobq_owner"):
                c.execute(f"DROP ROLE IF EXISTS {r}")

    def test_service_role_runs_the_queue(self):
        from .helpers import World, H
        if self._has_rows():
            return
        w = World(path=self.app)                 # registers bots + NBiS bindings as the service role
        w.job("G1")
        w.queue.dispatch()
        w.finish("G1")
        self.assertEqual(w.state("G1"), "succeeded")
        self.assertTrue(w.store.audit.verify()[0])

    def deny(self, sql, role=None):
        with self.psycopg.connect(self.app, autocommit=True) as c:
            if role:
                c.execute(f"SET ROLE {role}")
            with self.assertRaises(self.psycopg.Error, msg=sql):
                c.execute(sql)

    def test_history_cannot_be_rewritten(self):
        self.test_service_role_runs_the_queue() if not self._has_rows() else None
        for sql in ("UPDATE audit SET summary='x'", "DELETE FROM audit", "TRUNCATE audit",
                    "DELETE FROM jobs", "TRUNCATE jobs", "UPDATE meta SET v='9'"):
            self.deny(sql)

    def test_no_schema_changes_or_other_databases(self):
        self.deny("CREATE TABLE evil(x int)")
        self.deny("DROP TABLE jobs")
        self.deny("ALTER TABLE audit DISABLE TRIGGER ALL")
        with self.assertRaises(self.psycopg.Error):
            self.psycopg.connect(_dsn(dbname="postgres", user="nullink-jobq")).execute("CREATE TABLE x(y int)")

    def test_reader_role_sees_only_views(self):
        with self.psycopg.connect(self.app, autocommit=True) as c:
            c.execute("SET ROLE jobq_reader")
            c.execute("SELECT * FROM v_progress_jobs").fetchall()
        for t in ("jobs", "principals", "leases", "audit"):
            self.deny(f"SELECT * FROM {t}", role="jobq_reader")
        self.deny("INSERT INTO jobs(id) VALUES('x')", role="jobq_reader")

    def test_owner_trigger_blocks_audit_edits_even_for_owner(self):
        self._has_rows() or self.test_service_role_runs_the_queue()
        with self.psycopg.connect(_dsn(dbname="nullink_jobq"), autocommit=True) as c:
            c.execute("SET ROLE jobq_owner")
            for sql in ("UPDATE audit SET summary='x'", "DELETE FROM audit"):
                with self.assertRaises(self.psycopg.Error):
                    c.execute(sql)

    def _has_rows(self):
        with self.psycopg.connect(self.app) as c:
            return c.execute("SELECT count(*) FROM audit").fetchone()[0] > 0
