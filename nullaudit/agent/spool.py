"""Local durable buffer (SQLite outbox, WAL, synchronous=FULL), one per server.

The agent - not the producer - assigns server_seq, links prev_hash, hashes and signs.
An entry is acknowledged to the producer only after it is committed here.
Never drops silently: pressure and overflow become chained, visible entries.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path

from nullaudit import chain
from nullaudit.canon import canonicalize
from nullaudit.event import is_high_priority, now_utc, uuid7
from nullaudit.keys import SigningKey


class SpoolStateError(RuntimeError):
    """The spool's recorded chain head disagrees with its newest outbox row. Appends stop
    (fail closed) instead of linking a new entry to the wrong prev_hash or to genesis."""

# An escaped NUL in canonical JSON (not the literal text "\\u0000", whose backslash is doubled).
_NUL_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\u0000")

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
  server_seq   INTEGER PRIMARY KEY,
  event_id     TEXT NOT NULL UNIQUE,
  canonical    TEXT NOT NULL,
  prev_hash    BLOB NOT NULL,
  entry_hash   BLOB NOT NULL,
  source_sig   BLOB NOT NULL,
  created_at   TEXT NOT NULL,
  state        TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','acked')),
  acked_central_seq INTEGER
);
CREATE TABLE IF NOT EXISTS agent_state (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS outbox_no_edit BEFORE UPDATE OF canonical, prev_hash, entry_hash, source_sig, server_seq ON outbox
BEGIN SELECT RAISE(ABORT, 'outbox entries are immutable'); END;
"""


class Spool:
    def __init__(self, path: str | Path, server_id: str, key: SigningKey,
                 max_bytes: int = 256 * 1024 * 1024, keep_acked_days: int = 14):
        self.path = str(path)
        self.server_id = server_id
        self.key = key
        self.max_bytes = max_bytes
        self.keep_acked_days = keep_acked_days
        self._lock = threading.RLock()
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self._pressure_emitted = False

    # ---- state ----
    # One sqlite3 connection is shared by the main loop (sources, ship, prune) and the socket
    # thread (producer submits). sqlite3 connections are not safe for concurrent use: on
    # 2026-12-12 a ship-side read raced an append, the append's read of last_hash came back
    # empty and seq 84547 was linked to the genesis hash. Every statement now runs under
    # self._lock, and the head used for linking is read from the outbox inside the append's
    # write transaction.
    def _get(self, k: str, default=None):
        with self._lock:
            row = self.db.execute("SELECT v FROM agent_state WHERE k=?", (k,)).fetchone()
        return json.loads(row[0]) if row else default

    def _set(self, k: str, v) -> None:
        with self._lock:
            self.db.execute("INSERT INTO agent_state(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                            (k, json.dumps(v)))

    def set_state(self, state: dict) -> None:
        """Save source positions (full agent_state keys) on their own, without an entry."""
        with self._lock:
            for k, v in state.items():
                self._set(k, v)

    def _head_locked(self) -> tuple[int, bytes]:
        """Chain head for linking. Called only with self._lock held (head(), state(), _append_locked).

        The newest outbox row is authoritative (prune always keeps it). agent_state must agree
        with it; any disagreement - including a missing value - raises SpoolStateError. Genesis
        is used only when the spool has never held an entry."""
        row = self.db.execute("SELECT server_seq, entry_hash FROM outbox ORDER BY server_seq DESC LIMIT 1").fetchone()
        st_seq = self._get("last_seq")
        st_hash = self._get("last_hash")
        if row is None:
            if st_seq in (None, 0) and st_hash is None:
                return 0, chain.server_genesis(self.server_id)
            # Decision (2026-12-12): fail closed. prune_acked always keeps the newest row, so an
            # empty outbox with a recorded head means rows were removed outside the agent.
            # Continuing from state alone would hide that; an operator must look first.
            raise SpoolStateError(f"spool outbox is empty but state records seq {st_seq!r}")
        seq, h = int(row[0]), bytes(row[1])
        if st_seq != seq or st_hash != h.hex():
            raise SpoolStateError(f"spool head mismatch: outbox seq {seq}, state seq {st_seq!r}")
        return seq, h

    def head(self) -> tuple[int, bytes]:
        with self._lock:
            return self._head_locked()

    def size_bytes(self) -> int:
        with self._lock:
            row = self.db.execute("SELECT COALESCE(SUM(LENGTH(canonical)),0) FROM outbox WHERE state='pending'").fetchone()
        return int(row[0])

    def depth(self) -> int:
        with self._lock:
            return int(self.db.execute("SELECT COUNT(*) FROM outbox WHERE state='pending'").fetchone()[0])

    # ---- append ----
    def append(self, core: dict, host: dict, state: dict | None = None) -> dict | None:
        """core: output of event.normalize(). Returns {event_id, server_seq, entry_hash} or None
        when a low-priority entry was refused under pressure (counted, then reported).
        state: source position saved in the same transaction as the entry."""
        with self._lock:
            used = self.size_bytes()
            high = is_high_priority(core)
            if not high and used >= self.max_bytes * 0.9:
                dropped = self._get("dropped", {"count": 0, "classes": {}, "since": now_utc()})
                dropped["count"] += 1
                cls = (core.get("action") or "unknown").split(".")[0]
                dropped["classes"][cls] = dropped["classes"].get(cls, 0) + 1
                self._set("dropped", dropped)
                if not self._pressure_emitted:
                    self._pressure_emitted = True
                    self._append_locked({"v": 1, "action": "agent.spool.pressure", "actor_id": "system:agent",
                                         "actor_kind": "system", "actor_role": "system",
                                         "identity_source": "agent", "result": "info", "destructive": False,
                                         "ts_utc": now_utc(), "details": {"pending": self.depth(), "bytes": used},
                                         "tags": ["spool-pressure"]}, host)
                self.set_state(state or {})  # refused, but counted above: the source moves on
                return None
            self._flush_overflow_marker(host)
            return self._append_locked(core, host, state)

    def _flush_overflow_marker(self, host: dict) -> None:
        dropped = self._get("dropped")
        if dropped and dropped.get("count") and self.size_bytes() < self.max_bytes * 0.8:
            self._set("dropped", {"count": 0, "classes": {}, "since": now_utc()})
            self._pressure_emitted = False
            self._append_locked({"v": 1, "action": "agent.spool.overflow", "actor_id": "system:agent",
                                 "actor_kind": "system", "actor_role": "system", "identity_source": "agent",
                                 "result": "failed", "destructive": False, "ts_utc": now_utc(),
                                 "summary": f"Agent spool was full; {dropped['count']} low-priority entries were not recorded.",
                                 "details": {"dropped": dropped["count"], "classes": dropped["classes"]},
                                 "tags": ["spool-overflow", "gap"]}, host)

    def _append_locked(self, core: dict, host: dict, state: dict | None = None) -> dict:
        with self._lock:  # re-entrant; the whole read-link-insert-commit/rollback runs under it
            self.db.execute("BEGIN IMMEDIATE")
            try:
                seq, prev = self._head_locked()
                seq += 1
                entry = dict(core)
                entry.update(event_id=core.get("event_id") or uuid7(), server_id=self.server_id,
                             server_seq=seq, prev_hash=prev.hex(), host=host)
                entry = {k: v for k, v in entry.items() if v is not None}
                canonical = canonicalize(entry)
                if "\\u0000" in canonical and _NUL_ESCAPE.search(canonical):
                    # Postgres refuses it, and this immutable entry would block everything behind it.
                    raise ValueError("entry contains a NUL character")
                h = chain.entry_hash(canonical)
                sig = self.key.sign(h)
                self.db.execute("INSERT INTO outbox(server_seq,event_id,canonical,prev_hash,entry_hash,source_sig,created_at)"
                                " VALUES(?,?,?,?,?,?,?)", (seq, entry["event_id"], canonical, prev, h, sig, now_utc()))
                self._set("last_seq", seq)
                self._set("last_hash", h.hex())
                self.set_state(state or {})
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            return {"event_id": entry["event_id"], "server_seq": seq, "entry_hash": h.hex()}

    # ---- shipping ----
    def pending(self, from_seq: int, limit: int = 500, max_bytes: int = 512 * 1024) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT server_seq, canonical, entry_hash, prev_hash, source_sig FROM outbox"
                                   " WHERE server_seq>=? ORDER BY server_seq LIMIT ?", (from_seq, limit)).fetchall()
        out, size = [], 0
        for r in rows:
            size += len(r[1])
            if out and size > max_bytes:
                break
            out.append({"server_seq": r[0], "canonical": r[1], "entry_hash": bytes(r[2]).hex(),
                        "prev_hash": bytes(r[3]).hex(), "source_sig": bytes(r[4]).hex()})
        return out

    def mark_acked(self, through_seq: int, central_seq: int | None = None, head_hash: str | None = None) -> None:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("UPDATE outbox SET state='acked', acked_central_seq=COALESCE(acked_central_seq, ?)"
                                " WHERE server_seq<=? AND state='pending'", (central_seq, through_seq))
                if through_seq > self._get("last_acked_seq", 0):
                    self._set("last_acked_seq", through_seq)
                if head_hash:
                    self._set("last_ack_central_head", head_hash)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def prune_acked(self) -> int:
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - self.keep_acked_days * 86400))
        with self._lock:
            # Keep the newest acked row so the local chain head stays checkable.
            cur = self.db.execute("DELETE FROM outbox WHERE state='acked' AND created_at<? AND server_seq<"
                                  "(SELECT COALESCE(MAX(server_seq),0) FROM outbox WHERE state='acked')", (cutoff,))
            return cur.rowcount

    def last_acked(self) -> int:
        return int(self._get("last_acked_seq", 0))

    def state(self) -> dict:
        with self._lock:
            return self._state_locked()

    def _state_locked(self) -> dict:
        seq, h = self._head_locked()
        return {"last_seq": seq, "last_hash": h.hex(), "last_acked_seq": self.last_acked(),
                "pending": self.depth(), "pending_bytes": self.size_bytes(),
                "last_ack_central_head": self._get("last_ack_central_head")}
