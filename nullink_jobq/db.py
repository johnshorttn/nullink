"""Database backends for the Nullink job queue.

Two backends share one tiny interface so the same queue code runs on SQLite (tests, local
prototype) and on PostgreSQL (production, VPS Postgres 18, database nullink_jobq):

  conn.execute(sql, args) -> cursor-like (fetchone/fetchall/iter, rowcount, lastrowid)
  conn.begin() / commit() / rollback(), conn.in_transaction

SQL in the queue is written in the portable subset with '?' placeholders. For Postgres it is
translated: '?' -> '%s', literal '%' escaped, 'INSERT OR IGNORE' -> 'ON CONFLICT DO NOTHING', and
inserts into tables with a serial id get 'RETURNING id' so lastrowid works.

Writers are serialised exactly like SQLite's BEGIN IMMEDIATE: every Postgres write transaction
takes one transaction-scoped advisory lock first. The queue is small (tens of jobs), so one writer
at a time is plenty and it keeps the audit hash chain strictly ordered.
"""
from __future__ import annotations

import os
import re
import sqlite3

ADVISORY_KEY = 7262021     # pg_advisory_xact_lock key for the queue's single-writer rule
_SERIAL_TABLES = ("role_bindings", "approvals", "leases", "deliveries", "events")
_INSERT_RE = re.compile(r"^\s*INSERT\s+(OR\s+IGNORE\s+)?INTO\s+(\w+)", re.I)


class SqliteConn:
    kind = "sqlite"
    IntegrityError = sqlite3.IntegrityError
    DatabaseError = sqlite3.DatabaseError

    def __init__(self, path=":memory:"):
        self.path = path
        self.raw = sqlite3.connect(path, isolation_level=None, timeout=15, check_same_thread=False)
        self.raw.row_factory = sqlite3.Row
        self.raw.execute("PRAGMA foreign_keys=ON")
        if path != ":memory:":
            self.raw.execute("PRAGMA journal_mode=WAL")

    def load_schema(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "schema.sql")) as f:
            self.raw.executescript(f.read())

    @property
    def in_transaction(self):
        return self.raw.in_transaction

    def execute(self, sql, args=()):
        return self.raw.execute(sql, args)

    def begin(self):
        self.raw.execute("BEGIN IMMEDIATE")

    def commit(self):
        self.raw.execute("COMMIT")

    def rollback(self):
        self.raw.execute("ROLLBACK")

    def close(self):
        self.raw.close()


def translate(sql: str) -> tuple[str, bool]:
    """Portable SQL -> psycopg SQL. Returns (sql, wants_returning_id)."""
    q = sql.replace("%", "%%").replace("?", "%s")
    m = _INSERT_RE.match(q)
    returning = False
    if m:
        if m.group(1):
            q = q[:m.start(1)] + q[m.end(1):]
            if "ON CONFLICT" not in q.upper():
                q = q.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        if m.group(2).lower() in _SERIAL_TABLES and "RETURNING" not in q.upper():
            q = q.rstrip().rstrip(";") + " RETURNING id"
            returning = True
    return q, returning


class _PgCursor:
    def __init__(self, cur, returning):
        self._cur = cur
        self.rowcount = cur.rowcount
        self.lastrowid = None
        self._rows = None
        if returning:
            r = cur.fetchone()
            self.lastrowid = r["id"] if r else None
            self._rows = []

    def fetchone(self):
        if self._rows is not None:
            return self._rows.pop(0) if self._rows else None
        return self._cur.fetchone() if self._cur.description else None

    def fetchall(self):
        if self._rows is not None:
            out, self._rows = self._rows, []
            return out
        return self._cur.fetchall() if self._cur.description else []

    def __iter__(self):
        return iter(self.fetchall())


class PgConn:
    kind = "postgres"

    def __init__(self, dsn, search_path=None, connect=None):
        import psycopg
        from psycopg.rows import dict_row
        self.IntegrityError = psycopg.IntegrityError
        self.DatabaseError = psycopg.DatabaseError
        self.raw = (connect or psycopg.connect)(dsn, autocommit=True, row_factory=dict_row)
        self._tx = False
        if search_path:
            if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", search_path):
                raise ValueError("bad search_path")
            self.raw.execute(f"SET search_path TO {search_path}")

    @property
    def in_transaction(self):
        return self._tx

    def execute(self, sql, args=()):
        q, returning = translate(sql)
        return _PgCursor(self.raw.execute(q, tuple(args)), returning)

    def begin(self):
        self.raw.execute("BEGIN")
        self._tx = True
        try:
            self.raw.execute("SELECT pg_advisory_xact_lock(%s)", (ADVISORY_KEY,))
        except BaseException:
            self.rollback()
            raise

    def commit(self):
        try:
            self.raw.execute("COMMIT")
        finally:
            self._tx = False

    def rollback(self):
        try:
            self.raw.execute("ROLLBACK")
        finally:
            self._tx = False

    def close(self):
        self.raw.close()


def connect(target=":memory:", search_path=None):
    """'postgresql:...' / 'postgres:...' / 'host=... dbname=...' -> Postgres, anything else -> SQLite path."""
    if isinstance(target, str) and (target.startswith(("postgresql:", "postgres:")) or "dbname=" in target):
        return PgConn(target, search_path=search_path)
    c = SqliteConn(target)
    c.load_schema()
    return c
