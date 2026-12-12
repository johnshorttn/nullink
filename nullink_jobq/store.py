import threading
from contextlib import contextmanager

from .audit import AuditLog
from .db import connect
from .util import Clock

SCHEMA_VERSION = "2"


class Store:
    """One database connection plus a re-entrant transaction helper.

    Every state change happens inside tx() (SQLite: BEGIN IMMEDIATE; Postgres: BEGIN + the queue's
    advisory lock), so the state change and its audit row commit together or not at all.
    After a successful commit, on_commit hooks get the audit rows written in that transaction
    (used to mirror them to NullAudit; a mirror failure never affects the queue).
    """

    def __init__(self, path=":memory:", clock=None, search_path=None):
        self.path = path
        self.clock = clock or Clock()
        self.conn = connect(path, search_path=search_path)
        self.kind = self.conn.kind
        self.IntegrityError = self.conn.IntegrityError
        self.DatabaseError = self.conn.DatabaseError
        self._lock = threading.RLock()
        self._depth = 0
        self.on_commit = []          # callables(list_of_audit_entries)
        self._pending_audit = []
        if self.kind == "sqlite":
            self.conn.execute("INSERT OR IGNORE INTO meta(k, v) VALUES('schema_version', ?)", (SCHEMA_VERSION,))
        self.audit = AuditLog(self)

    @contextmanager
    def tx(self):
        with self._lock:
            if self._depth > 0:
                self._depth += 1
                try:
                    yield self.conn
                finally:
                    self._depth -= 1
                return
            self.conn.begin()
            self._depth = 1
            self._pending_audit = []
            try:
                yield self.conn
            except BaseException:
                self._depth = 0
                self._pending_audit = []
                self.conn.rollback()
                raise
            else:
                self._depth = 0
                self.conn.commit()
                rows, self._pending_audit = self._pending_audit, []
                for fn in self.on_commit:
                    try:
                        fn(rows)
                    except Exception:
                        pass

    def now(self) -> float:
        return self.clock.now()

    def one(self, sql, args=()):
        with self._lock:
            return self.conn.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        with self._lock:
            return self.conn.execute(sql, args).fetchall()

    def close(self):
        self.conn.close()
