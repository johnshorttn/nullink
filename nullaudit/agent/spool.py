"""Local durable buffer (SQLite outbox, WAL, synchronous=FULL), one per server.

The agent - not the producer - assigns server_seq, links prev_hash, hashes and signs.
An entry is acknowledged to the producer only after it is committed here.
Never drops silently: pressure and overflow become chained, visible entries.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from nullaudit import chain
from nullaudit.canon import canonicalize
from nullaudit.event import is_high_priority, now_utc, uuid7
from nullaudit.keys import SigningKey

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
    def _get(self, k: str, default=None):
        row = self.db.execute("SELECT v FROM agent_state WHERE k=?", (k,)).fetchone()
        return json.loads(row[0]) if row else default

    def _set(self, k: str, v) -> None:
        self.db.execute("INSERT INTO agent_state(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (k, json.dumps(v)))

    def head(self) -> tuple[int, bytes]:
        seq = self._get("last_seq", 0)
        h = self._get("last_hash")
        return seq, (bytes.fromhex(h) if h else chain.server_genesis(self.server_id))

    def size_bytes(self) -> int:
        row = self.db.execute("SELECT COALESCE(SUM(LENGTH(canonical)),0) FROM outbox WHERE state='pending'").fetchone()
        return int(row[0])

    def depth(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM outbox WHERE state='pending'").fetchone()[0])

    # ---- append ----
    def append(self, core: dict, host: dict) -> dict | None:
        """core: output of event.normalize(). Returns {event_id, server_seq, entry_hash} or None
        when a low-priority entry was refused under pressure (counted, then reported)."""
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
                return None
            self._flush_overflow_marker(host)
            return self._append_locked(core, host)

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

    def _append_locked(self, core: dict, host: dict) -> dict:
        seq, prev = self.head()
        seq += 1
        entry = dict(core)
        entry.update(event_id=core.get("event_id") or uuid7(), server_id=self.server_id,
                     server_seq=seq, prev_hash=prev.hex(), host=host)
        entry = {k: v for k, v in entry.items() if v is not None}
        canonical = canonicalize(entry)
        h = chain.entry_hash(canonical)
        sig = self.key.sign(h)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO outbox(server_seq,event_id,canonical,prev_hash,entry_hash,source_sig,created_at)"
                            " VALUES(?,?,?,?,?,?,?)", (seq, entry["event_id"], canonical, prev, h, sig, now_utc()))
            self._set("last_seq", seq)
            self._set("last_hash", h.hex())
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise
        return {"event_id": entry["event_id"], "server_seq": seq, "entry_hash": h.hex()}

    # ---- shipping ----
    def pending(self, from_seq: int, limit: int = 500, max_bytes: int = 512 * 1024) -> list[dict]:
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
            self.db.execute("UPDATE outbox SET state='acked', acked_central_seq=COALESCE(acked_central_seq, ?)"
                            " WHERE server_seq<=? AND state='pending'", (central_seq, through_seq))
            if through_seq > self._get("last_acked_seq", 0):
                self._set("last_acked_seq", through_seq)
            if head_hash:
                self._set("last_ack_central_head", head_hash)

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
        seq, h = self.head()
        return {"last_seq": seq, "last_hash": h.hex(), "last_acked_seq": self.last_acked(),
                "pending": self.depth(), "pending_bytes": self.size_bytes(),
                "last_ack_central_head": self._get("last_ack_central_head")}
