"""SQLite storage for rooms, messages, chains, and turns.

The budget ledger uses the same file and its own short connections so a
reservation can commit before a provider call without holding this connection.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS rooms (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  goal TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'mention',
  status TEXT NOT NULL DEFAULT 'active',
  pause_reason TEXT,
  daily_cap_micros INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS room_members (
  room_id TEXT NOT NULL REFERENCES rooms(id),
  bot_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  PRIMARY KEY (room_id, bot_id)
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id TEXT NOT NULL REFERENCES rooms(id),
  speaker TEXT NOT NULL,
  speaker_kind TEXT NOT NULL,
  text TEXT NOT NULL,
  created_at TEXT NOT NULL,
  idempotency_key TEXT,
  chain_id TEXT,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_idem
  ON messages(room_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_msg_room ON messages(room_id, id);

CREATE TABLE IF NOT EXISTS chains (
  id TEXT PRIMARY KEY,
  room_id TEXT NOT NULL REFERENCES rooms(id),
  human_message_id INTEGER NOT NULL,
  opened_at TEXT NOT NULL,
  bot_turns INTEGER NOT NULL DEFAULT 0,
  consecutive_b2b INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  close_reason TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS turns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chain_id TEXT NOT NULL,
  room_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  cause TEXT NOT NULL,
  status TEXT NOT NULL,
  skip_reason TEXT,
  reservation_id INTEGER,
  message_id INTEGER,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_turns_chain ON turns(chain_id, status);
CREATE INDEX IF NOT EXISTS idx_turns_bot ON turns(bot_id, started_at);

CREATE TABLE IF NOT EXISTS reservations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  model TEXT NOT NULL,
  month_key TEXT NOT NULL,
  day_key TEXT NOT NULL,
  reserved_micros INTEGER NOT NULL,
  settled_micros INTEGER,
  status TEXT NOT NULL,
  input_tokens_est INTEGER NOT NULL,
  output_tokens_cap INTEGER NOT NULL,
  in_per_million INTEGER NOT NULL,
  out_per_million INTEGER NOT NULL,
  input_tokens INTEGER,
  output_tokens INTEGER,
  usage_missing INTEGER NOT NULL DEFAULT 0,
  over_reservation INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  settled_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_res_month ON reservations(month_key, status);
CREATE INDEX IF NOT EXISTS idx_res_room_day ON reservations(room_id, day_key, status);

CREATE TABLE IF NOT EXISTS slack_threads (
  room_id TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  thread_ts TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS slack_cursors (
  room_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  last_message_id INTEGER NOT NULL,
  PRIMARY KEY (room_id, bot_id)
);
"""


def iso(when: datetime) -> str:
    if when.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return when.astimezone(timezone.utc).isoformat()


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
    if "slack_ts" not in cols:
        conn.execute("ALTER TABLE messages ADD COLUMN slack_ts TEXT")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_slack ON messages(room_id, slack_ts) "
        "WHERE slack_ts IS NOT NULL"
    )


class Clock:
    """Injectable clock. Tests pin it; production reads the system clock."""

    def __init__(self, start: datetime | None = None):
        self._lock = threading.Lock()
        self._fixed = start

    def now(self) -> datetime:
        with self._lock:
            if self._fixed is not None:
                return self._fixed
        return datetime.now(timezone.utc)

    def set(self, when: datetime) -> None:
        if when.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        with self._lock:
            self._fixed = when


class Store:
    def __init__(self, path: str, clock: Clock | None = None):
        self.path = str(path)
        self.clock = clock or Clock()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._closed = False
        self._conn = connect(self.path)
        ensure_schema(self._conn)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def transaction(self, fn):
        """Run fn(conn) inside BEGIN IMMEDIATE. fn must not call the ledger or this again."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn(self._conn)
                self._conn.execute("COMMIT")
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            self._cond.notify_all()
            return result

    def read(self, fn):
        with self._lock:
            return fn(self._conn)

    def recover_interrupted(self) -> int:
        """A turn left `running` by a crash is not retried. Its reservation, if any, stays open."""
        stamp = iso(self.clock.now())

        def fn(conn):
            cur = conn.execute(
                "UPDATE turns SET status='skipped', skip_reason='interrupted', finished_at=? "
                "WHERE status='running'",
                (stamp,),
            )
            return cur.rowcount

        return self.transaction(fn)

    def wait_for_messages(self, room_id: str, after: int, timeout: float, limit: int = 100) -> list[dict]:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                if self._closed:
                    return []
                try:
                    rows = messages_after(self._conn, room_id, after, limit)
                except sqlite3.ProgrammingError:
                    return []
                if rows:
                    return rows
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._closed:
                    return []
                self._cond.wait(remaining)


def messages_after(conn, room_id: str, after: int, limit: int) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM messages WHERE room_id=? AND id>? ORDER BY id ASC LIMIT ?",
        (room_id, int(after), int(limit)),
    ).fetchall()
    return [dict(row) for row in rows]


def public_message(row: dict) -> dict:
    return {
        "id": row["id"],
        "room_id": row["room_id"],
        "speaker": row["speaker"],
        "speaker_kind": row["speaker_kind"],
        "text": row["text"],
        "created": row["created_at"],
        "idempotency_key": row["idempotency_key"],
        "chain_id": row["chain_id"],
    }
