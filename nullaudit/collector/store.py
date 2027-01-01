"""Central store. PostgresStore is production; SQLiteStore is for tests and the documented
SQLite-only fallback. Both expose the same methods. The ingest path only ever INSERTs into
evidence tables; there is no update or delete method for events anywhere in this code.
"""
from __future__ import annotations

import base64
import json
import logging
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from nullaudit import chain

SQL_DIR = Path(__file__).resolve().parent.parent / "sql"
log = logging.getLogger("nullaudit.store")

EVENT_COLS = ["ingest_seq", "event_id", "server_id", "stream", "integrity", "server_seq", "ts_utc",
              "ts_received", "clock_skew_ms", "actor_id", "actor_kind", "actor_role", "identity_source",
              "identity_ref", "on_behalf_of", "action", "category", "target_type", "target", "project",
              "job_id", "session_id", "src_ip", "reason", "result", "destructive", "approval_state",
              "approval_ref", "caused_by", "summary", "details", "redaction", "host", "source", "pii",
              "canon_version", "canonical", "prev_hash", "entry_hash", "source_sig", "central_prev_hash",
              "central_hash", "central_meta", "legacy_source_id", "legacy_locator", "legacy_line_sha256"]
JSON_COLS = {"details", "redaction", "host", "source"}
BYTES_COLS = {"prev_hash", "entry_hash", "source_sig", "central_prev_hash", "central_hash", "legacy_line_sha256"}
LIST_COLS = [c for c in EVENT_COLS if c not in ("canonical", "central_meta", "source_sig")]
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9:._/@-]{0,63}$")


def project(core: dict, *, integrity: str, ts_received: str) -> dict:
    """Canonical core -> column values (everything except central-chain fields)."""
    row = {c: None for c in EVENT_COLS}
    for c in ("event_id", "server_id", "stream", "actor_id", "actor_kind", "actor_role", "identity_source",
              "identity_ref", "on_behalf_of", "action", "category", "target_type", "target", "project",
              "job_id", "session_id", "src_ip", "reason", "result", "approval_state", "approval_ref",
              "caused_by", "summary"):
        row[c] = core.get(c)
    row["integrity"] = integrity
    row["server_seq"] = core.get("server_seq") if integrity == "chained" else None
    row["ts_utc"] = core.get("ts_utc")
    row["ts_received"] = ts_received
    row["destructive"] = bool(core.get("destructive"))
    row["pii"] = bool(core.get("pii"))
    row["details"] = core.get("details") or {}
    row["redaction"] = core.get("redaction")
    row["host"] = core.get("host") or {}
    row["source"] = core.get("source")
    row["canon_version"] = int(core.get("v") or 1)
    if not row["stream"]:
        row["stream"] = (core.get("source") or {}).get("name") or core.get("action", "x").split(".")[0]
    return row


def _same_ts(a, b) -> bool:
    if a == b:
        return True
    try:
        return (datetime.fromisoformat(str(a).replace("Z", "+00:00"))
                == datetime.fromisoformat(str(b).replace("Z", "+00:00")))
    except (TypeError, ValueError):
        return False


def column_mismatches(row: dict) -> list[str]:
    """Stored columns that differ from the hashed canonical text. People read the columns, but only
    the canonical text is hashed and signed, so an edited column must count as tampering.
    clock_skew_ms is the only projected value with no hashed copy to compare against."""
    try:
        core = json.loads(row["canonical"])
        received = json.loads(row["central_meta"]).get("ts_received")
        want = project(core, integrity="imported" if core.get("integrity") == "imported" else "chained",
                       ts_received=received)
        legacy = core.get("legacy") if want["integrity"] == "imported" else None
        legacy = legacy or {}
        want.update(legacy_source_id=legacy.get("source"), legacy_locator=legacy.get("locator"))
        hexes = {"legacy_line_sha256": legacy.get("line_sha256"),
                 "prev_hash": core.get("prev_hash") if want["integrity"] == "chained" else None}
    except (AttributeError, KeyError, TypeError, ValueError):
        return ["canonical"]
    unchecked = {"ingest_seq", "clock_skew_ms", "canonical", "entry_hash", "source_sig", "central_prev_hash",
                 "central_hash", "central_meta", *hexes}
    bad = []
    for c in EVENT_COLS:
        if c in hexes:
            have = row.get(c)
            if (None if have is None else bytes(have).hex()) != hexes[c]:
                bad.append(c)
        elif c not in unchecked:
            same = _same_ts(row.get(c), want[c]) if c in ("ts_utc", "ts_received") else row.get(c) == want[c]
            if not same:
                bad.append(c)
    return bad


def _iso(v):
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return v


def encode_cursor(seq: int) -> str:
    return base64.urlsafe_b64encode(f"s:{int(seq)}".encode()).decode().rstrip("=")


def decode_cursor(cur: str | None) -> int | None:
    if not cur:
        return None
    try:
        raw = base64.urlsafe_b64decode(cur + "=" * (-len(cur) % 4)).decode()
        if raw.startswith("s:"):
            return int(raw[2:])
    except (ValueError, UnicodeDecodeError):
        pass
    return None


class BaseStore:
    ph = "?"
    ipcast = ""
    lock_sql: str | None = None

    # ---------------- helpers ----------------
    def _q(self, sql: str) -> str:
        return sql if self.ph == "?" else sql.replace("?", "%s")

    def _row(self, cols, values) -> dict:
        d = dict(zip(cols, values))
        for k in list(d):
            v = d[k]
            if k in JSON_COLS or k in ("server_heads", "filter", "allowed_ips_json"):
                if isinstance(v, str):
                    try:
                        d[k] = json.loads(v)
                    except ValueError:
                        pass
            elif k in BYTES_COLS or k in ("agent_pubkey", "last_entry_hash", "last_hash", "signature"):
                if v is not None:
                    d[k] = bytes(v)
            elif k in ("destructive", "pii"):
                d[k] = bool(v)
            elif k in ("event_id", "approval_ref", "caused_by") and v is not None:
                d[k] = str(v)
            else:
                d[k] = _iso(v)
        return d

    def _fetchall(self, sql, params=()):
        with self.read() as cur:
            cur.execute(self._q(sql), params)
            cols = [c[0] for c in cur.description]
            return [self._row(cols, r) for r in cur.fetchall()]

    def _fetchone(self, sql, params=()):
        rows = self._fetchall(sql, params)
        return rows[0] if rows else None

    def _jsonp(self, v):
        return None if v is None else json.dumps(v, separators=(",", ":"), ensure_ascii=False)

    # ---------------- servers ----------------
    def register_server(self, server_id: str, display_name: str, os_family: str, pubkey: bytes,
                        allowed_ips: list[str], registered_by: str = "john", machine_id: str | None = None,
                        tailscale_node_id: str | None = None) -> None:
        with self.write() as cur:
            cur.execute(self._q("INSERT INTO {s}servers(server_id,display_name,machine_id,os_family,agent_pubkey,"
                                "allowed_ips,tailscale_node_id,registered_at,registered_by) VALUES(?,?,?,?,?,?{c},?,?,?)"
                                .format(s=self.s, c=self.ipcast)),
                        (server_id, display_name, machine_id, os_family, pubkey, self._ips(allowed_ips),
                         tailscale_node_id, _now(), registered_by))
            cur.execute(self._q(f"INSERT INTO {self.s}server_status(server_id,state) VALUES(?, 'ok')"), (server_id,))

    def get_server(self, server_id: str) -> dict | None:
        r = self._fetchone(f"SELECT server_id, display_name, os_family, agent_pubkey, allowed_ips, machine_id"
                           f" FROM {self.s}servers WHERE server_id=?", (server_id,))
        if r:
            r["allowed_ips"] = self._ips_out(r["allowed_ips"])
        return r

    def server_head(self, server_id: str) -> tuple[int, bytes]:
        r = self._fetchone(f"SELECT server_seq, entry_hash FROM {self.s}events WHERE server_id=? AND server_seq IS NOT NULL"
                           f" ORDER BY server_seq DESC LIMIT 1", (server_id,))
        if not r:
            return 0, chain.server_genesis(server_id)
        return int(r["server_seq"]), r["entry_hash"]

    def entry_hashes(self, server_id: str, seq_from: int, seq_to: int) -> dict[int, bytes]:
        rows = self._fetchall(f"SELECT server_seq, entry_hash FROM {self.s}events WHERE server_id=? AND server_seq BETWEEN ? AND ?",
                              (server_id, seq_from, seq_to))
        return {int(r["server_seq"]): r["entry_hash"] for r in rows}

    def central_head(self) -> tuple[int, bytes]:
        r = self._fetchone(f"SELECT last_seq, last_hash FROM {self.s}chain_head")
        return int(r["last_seq"]), r["last_hash"]

    # ---------------- ingest (INSERT only) ----------------
    def append(self, rows: list[dict], ts_received: str, tagger=None) -> dict:
        """rows: projected dicts with canonical, entry_hash, prev_hash, source_sig set.
        Assigns gapless ingest_seq + central chain under one lock and one transaction."""
        with self.write() as cur:
            if self.lock_sql:
                cur.execute(self.lock_sql)
            cur.execute(self._q(f"SELECT last_seq, last_hash FROM {self.s}chain_head"))
            last_seq, last_hash = cur.fetchone()
            last_hash = bytes(last_hash)
            first = last_seq + 1
            for row in rows:
                last_seq += 1
                meta = chain.central_meta(last_seq, row["server_id"], row.get("server_seq"), ts_received)
                ch = chain.central_hash(last_hash, row["entry_hash"], meta)
                row.update(ingest_seq=last_seq, central_prev_hash=last_hash, central_hash=ch, central_meta=meta,
                           ts_received=ts_received)
                self._insert_event(cur, row)
                last_hash = ch
                if tagger:
                    for tag in tagger(row):
                        self._insert_tag(cur, last_seq, tag, "auto", "collector")
            self._advance_head(cur, last_seq, last_hash)
        self._notify(last_seq)
        return {"central_seq_from": first, "central_seq_to": last_seq, "central_head": last_hash.hex()}

    def _insert_event(self, cur, row: dict) -> None:
        vals = []
        for c in EVENT_COLS:
            v = row.get(c)
            if c in JSON_COLS:
                v = self._jsonp(v) if v is not None or c in ("details", "host") else None
                if c == "details" and v is None:
                    v = "{}"
            vals.append(v)
        cur.execute(self._q(f"INSERT INTO {self.s}events({','.join(EVENT_COLS)}) VALUES({','.join('?' * len(EVENT_COLS))})"),
                    vals)

    def _insert_tag(self, cur, seq: int, tag: str, source: str, by: str) -> None:
        if not TAG_RE.match(tag):
            return
        cur.execute(self._q(f"INSERT INTO {self.vs}event_tags(event_seq,tag,source,rule_version,added_by,added_at)"
                            f" VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING"), (seq, tag, source, 1, by, _now()))

    def update_status(self, server_id: str, **f) -> None:
        # Returning to ok clears a stale note (for example "missed heartbeats").
        if f.get("state") == "ok" and "note" not in f:
            f["note"] = None
        cols = [k for k in ("last_seen", "last_server_seq", "last_entry_hash", "last_heartbeat", "state", "note") if k in f]
        if not cols:
            return
        with self.write() as cur:
            cur.execute(self._q(f"UPDATE {self.s}server_status SET {', '.join(c + '=?' for c in cols)} WHERE server_id=?"),
                        [f[c] for c in cols] + [server_id])

    def add_server_fact(self, server_id: str, host: dict) -> None:
        with self.write() as cur:
            cur.execute(self._q(f"INSERT INTO {self.s}server_facts(server_id, observed_at, host) VALUES(?,?,?)"),
                        (server_id, _now(), self._jsonp(host)))

    def last_server_fact(self, server_id: str) -> dict | None:
        r = self._fetchone(f"SELECT host FROM {self.s}server_facts WHERE server_id=? ORDER BY fact_id DESC LIMIT 1",
                           (server_id,))
        return r["host"] if r else None

    # ---------------- checkpoints ----------------
    def add_checkpoint(self, cp: dict) -> int:
        with self.write() as cur:
            cur.execute(self._q(f"INSERT INTO {self.s}checkpoints(created_at,central_seq,central_hash,server_heads,body,key_id,signature)"
                                f" VALUES(?,?,?,?,?,?,?) RETURNING checkpoint_id"),
                        (cp["created_at"], cp["central_seq"], bytes.fromhex(cp["central_hash"]),
                         self._jsonp(cp["server_heads"]), cp["body"], cp["key_id"], bytes.fromhex(cp["signature"])))
            return int(cur.fetchone()[0])

    def add_witness(self, checkpoint_id: int, witness_id: str, location_ref: str | None) -> None:
        with self.write() as cur:
            cur.execute(self._q(f"INSERT INTO {self.s}checkpoint_witnesses(checkpoint_id,witness_id,witnessed_at,location_ref)"
                                f" VALUES(?,?,?,?) ON CONFLICT DO NOTHING"), (checkpoint_id, witness_id, _now(), location_ref))

    def latest_checkpoint(self) -> dict | None:
        cp = self._fetchone(f"SELECT checkpoint_id, created_at, central_seq, central_hash, server_heads, body, key_id, signature"
                            f" FROM {self.s}checkpoints ORDER BY checkpoint_id DESC LIMIT 1")
        if cp:
            cp["witnesses"] = self._fetchall(f"SELECT witness_id, witnessed_at, location_ref FROM {self.s}checkpoint_witnesses"
                                             f" WHERE checkpoint_id=?", (cp["checkpoint_id"],))
        return cp

    def server_heads(self) -> dict:
        rows = self._fetchall(f"SELECT server_id, MAX(server_seq) AS seq FROM {self.s}events WHERE server_seq IS NOT NULL GROUP BY server_id")
        out = {}
        for r in rows:
            _, h = self.server_head(r["server_id"])
            out[r["server_id"]] = {"seq": int(r["seq"]), "hash": h.hex()}
        return out

    # ---------------- legacy ----------------
    def register_legacy_source(self, sid: str, server_id: str, path: str, kind: str, adapter: str, version: str) -> None:
        with self.write() as cur:
            cur.execute(self._q(f"INSERT INTO {self.s}legacy_sources(legacy_source_id,server_id,path,kind,adapter,adapter_version,registered_at)"
                                f" VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING"), (sid, server_id, path, kind, adapter, version, _now()))
            cur.execute(self._q(f"INSERT INTO {self.s}legacy_cursors(legacy_source_id,last_offset) VALUES(?,0) ON CONFLICT DO NOTHING"), (sid,))

    def legacy_cursor(self, sid: str) -> dict | None:
        return self._fetchone(f"SELECT * FROM {self.s}legacy_cursors WHERE legacy_source_id=?", (sid,))

    def set_legacy_cursor(self, sid: str, **f) -> None:
        cols = list(f)
        with self.write() as cur:
            cur.execute(self._q(f"UPDATE {self.s}legacy_cursors SET {', '.join(c + '=?' for c in cols)} WHERE legacy_source_id=?"),
                        [f[c] for c in cols] + [sid])

    def legacy_seen(self, sid: str, locator: str, line_sha: bytes) -> bool:
        return self._fetchone(f"SELECT 1 AS x FROM {self.s}events WHERE legacy_source_id=? AND legacy_locator=? AND legacy_line_sha256=?",
                              (sid, locator, line_sha)) is not None

    # ---------------- reads (reader role) ----------------
    def get_event(self, event_id: str | None = None, ingest_seq: int | None = None) -> dict | None:
        if event_id:
            e = self._fetchone(f"SELECT * FROM {self.s}events WHERE event_id=?", (event_id,))
        else:
            e = self._fetchone(f"SELECT * FROM {self.s}events WHERE ingest_seq=?", (ingest_seq,))
        if e:
            e["tags"] = self.tags_for([e["ingest_seq"]]).get(e["ingest_seq"], [])
        return e

    def tags_for(self, seqs: list[int]) -> dict[int, list[dict]]:
        if not seqs:
            return {}
        rows = self._fetchall(f"SELECT event_seq, tag, source FROM {self.vs}event_tags WHERE removed_at IS NULL AND event_seq IN"
                              f" ({','.join('?' * len(seqs))}) ORDER BY tag", tuple(seqs))
        out: dict[int, list[dict]] = {}
        for r in rows:
            out.setdefault(int(r["event_seq"]), []).append({"tag": r["tag"], "source": r["source"]})
        return out

    def query(self, f: dict, limit: int = 50, cursor: str | None = None, direction: str = "desc") -> dict:
        where, params = [], []
        for col, key in (("actor_id", "actor"), ("server_id", "server"), ("action", "action"), ("result", "result"),
                         ("job_id", "job_id"), ("project", "project"), ("stream", "source"),
                         ("actor_kind", "actor_kind"), ("integrity", "integrity"), ("session_id", "session_id")):
            vals = f.get(key)
            if vals:
                vals = vals if isinstance(vals, list) else [vals]
                where.append(f"{col} IN ({','.join('?' * len(vals))})")
                params.extend(vals)
        if f.get("action_prefix"):
            where.append("action LIKE ?")
            params.append(str(f["action_prefix"]).replace("%", "") + "%")
        if f.get("exclude_action_prefix"):
            where.append("action NOT LIKE ?")
            params.append(str(f["exclude_action_prefix"]).replace("%", "") + "%")
        if f.get("destructive"):
            where.append("destructive = ?")
            params.append(True)
        if f.get("from"):
            where.append("ts_utc >= ?")
            params.append(f["from"])
        if f.get("to"):
            where.append("ts_utc < ?")
            params.append(f["to"])
        for tag in (f.get("tag") or []):
            where.append(f"EXISTS (SELECT 1 FROM {self.vs}event_tags t WHERE t.event_seq=e.ingest_seq AND t.tag=? AND t.removed_at IS NULL)")
            params.append(tag)
        if f.get("q"):
            frag, p = self._search_clause(str(f["q"]))
            if frag:
                where.append(frag)
                params.extend(p)
        after = decode_cursor(cursor)
        asc = direction == "asc"
        if after is not None:
            where.append("ingest_seq > ?" if asc else "ingest_seq < ?")
            params.append(after)
        limit = max(1, min(int(limit or 50), 200))
        sql = (f"SELECT * FROM {self.s}events e" + (" WHERE " + " AND ".join(where) if where else "")
               + f" ORDER BY ingest_seq {'ASC' if asc else 'DESC'} LIMIT {limit + 1}")
        rows = self._fetchall(sql, tuple(params))
        more = len(rows) > limit
        rows = rows[:limit]
        tags = self.tags_for([r["ingest_seq"] for r in rows])
        for r in rows:
            r["tags"] = tags.get(r["ingest_seq"], [])
        head, _ = self.central_head()
        return {"items": rows, "next_cursor": encode_cursor(rows[-1]["ingest_seq"]) if more and rows else None,
                "head": {"ingest_seq": head}}

    def events_after(self, seq: int, limit: int = 200) -> list[dict]:
        return self._fetchall(f"SELECT {', '.join(EVENT_COLS)} FROM {self.s}events"
                              f" WHERE ingest_seq > ? ORDER BY ingest_seq LIMIT ?", (seq, limit))

    def chain_rows(self, seq_from: int = 1, seq_to: int | None = None) -> list[dict]:
        sql = (f"SELECT ingest_seq, server_id, server_seq, integrity, canonical, entry_hash, prev_hash, source_sig,"
               f" central_prev_hash, central_hash, central_meta FROM {self.s}events WHERE ingest_seq >= ?")
        params = [seq_from]
        if seq_to is not None:
            sql += " AND ingest_seq <= ?"
            params.append(seq_to)
        return self._fetchall(sql + " ORDER BY ingest_seq", tuple(params))

    def check_columns(self, seq_from: int, seq_to: int, page: int = 500) -> dict:
        """Compare every displayed column with the canonical text, a page at a time."""
        checked = 0
        for start in range(seq_from, seq_to + 1, page):
            for r in self._fetchall(f"SELECT {', '.join(EVENT_COLS)} FROM {self.s}events"
                                    f" WHERE ingest_seq BETWEEN ? AND ? ORDER BY ingest_seq",
                                    (start, min(start + page - 1, seq_to))):
                bad = column_mismatches(r)
                if bad:
                    return {"ok": False, "checked": checked, "broken_at": r["ingest_seq"], "fields": bad,
                            "reason": "columns differ from canonical text (edited): " + ", ".join(bad)}
                checked += 1
        return {"ok": True, "checked": checked, "broken_at": None, "fields": [], "reason": None}

    def chain_break_rows(self, collector_id: str) -> list[dict]:
        """The collector's recorded integrity.chain_break events (read-only)."""
        return self._fetchall(f"SELECT ingest_seq, server_id, server_seq, integrity, canonical, entry_hash, source_sig"
                              f" FROM {self.s}events WHERE server_id=? AND action=? ORDER BY ingest_seq",
                              (collector_id, "integrity.chain_break"))

    def server_rows(self, server_id: str) -> list[dict]:
        return self._fetchall(f"SELECT server_seq, canonical, entry_hash, prev_hash, source_sig FROM {self.s}events"
                              f" WHERE server_id=? AND server_seq IS NOT NULL ORDER BY server_seq", (server_id,))

    def servers_overview(self) -> list[dict]:
        rows = self._fetchall(f"SELECT s.server_id, s.display_name, s.os_family, s.allowed_ips, st.last_seen,"
                              f" st.last_server_seq, st.last_heartbeat, st.state, st.note FROM {self.s}servers s"
                              f" LEFT JOIN {self.s}server_status st ON st.server_id=s.server_id ORDER BY s.server_id")
        for r in rows:
            r["allowed_ips"] = self._ips_out(r["allowed_ips"])
            r["host"] = self.last_server_fact(r["server_id"])
        return rows

    def tag_counts(self, limit: int = 200) -> list[dict]:
        return self._fetchall(f"SELECT tag, COUNT(*) AS n FROM {self.vs}event_tags WHERE removed_at IS NULL"
                              f" GROUP BY tag ORDER BY n DESC, tag LIMIT {int(limit)}")

    def add_manual_tag(self, seq: int, tag: str, by: str) -> bool:
        if not TAG_RE.match(tag):
            raise ValueError("bad tag")
        with self.write() as cur:
            cur.execute(self._q(f"SELECT removed_at FROM {self.vs}event_tags WHERE event_seq=? AND tag=?"), (seq, tag))
            r = cur.fetchone()
            if r and r[0] is None:
                return False
            if r:
                raise ValueError("tag was removed earlier; removals are final in v1")
            self._insert_tag(cur, seq, tag, "manual", by)
            return True

    def remove_manual_tag(self, seq: int, tag: str, by: str) -> bool:
        with self.write() as cur:
            cur.execute(self._q(f"UPDATE {self.vs}event_tags SET removed_by=?, removed_at=? WHERE event_seq=? AND tag=?"
                                f" AND source='manual' AND removed_at IS NULL"), (by, _now(), seq, tag))
            return cur.rowcount > 0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SQLiteStore(BaseStore):
    s = ""
    vs = ""

    def __init__(self, path: str = ":memory:"):
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.executescript((SQL_DIR / "sqlite_central.sql").read_text())
        if not self.db.execute("SELECT 1 FROM chain_head").fetchone():
            self.db.execute("INSERT INTO chain_head VALUES(1, 0, ?)", (chain.CENTRAL_GENESIS,))
        self._cond = threading.Condition()
        self._last_notified = 0

    @contextmanager
    def read(self):
        with self._lock:
            cur = self.db.cursor()
            try:
                yield cur
            finally:
                cur.close()

    @contextmanager
    def write(self):
        with self._lock:
            cur = self.db.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise
            finally:
                cur.close()

    def _ips(self, ips):
        return json.dumps(list(ips or []))

    def _ips_out(self, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except ValueError:
                return []
        return list(v or [])

    def _insert_event(self, cur, row):
        # Mirror the Postgres chain guard in application code (SQLite has no sha256()).
        if chain.entry_hash(row["canonical"]) != row["entry_hash"]:
            raise ValueError("entry_hash does not match canonical text")
        super()._insert_event(cur, row)
        body = " ".join(str(x) for x in (row.get("summary"), row.get("action"), row.get("actor_id"), row.get("target"),
                                         row.get("project"), row.get("job_id"), row.get("reason"), row.get("result"),
                                         row.get("server_id"), row.get("stream"),
                                         json.dumps(row.get("details") or {}, ensure_ascii=False)) if x)
        cur.execute("INSERT INTO events_fts(rowid, body) VALUES(?,?)", (row["ingest_seq"], body))

    def _advance_head(self, cur, seq, h):
        cur.execute("UPDATE chain_head SET last_seq=?, last_hash=? WHERE id=1", (seq, h))

    def _search_clause(self, q: str):
        terms = re.findall(r"[\w@:./-]+", q, flags=re.UNICODE)[:12]
        if not terms:
            return None, []
        match = " AND ".join('"' + t.replace('"', '') + '"' for t in terms)
        return "ingest_seq IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)", [match]

    def _notify(self, seq: int) -> None:
        with self._cond:
            self._last_notified = seq
            self._cond.notify_all()

    def wait_for_new(self, after_seq: int, timeout: float) -> bool:
        """Wake when a row past after_seq exists. In-process condition; the cheap MAX() check
        covers writers in other processes (fallback mode only)."""
        with self._cond:
            if self._last_notified > after_seq:
                return True
            self._cond.wait(timeout=min(timeout, 5.0))
        return self.central_head()[0] > after_seq


class StoreUnavailable(Exception):
    """Postgres is unreachable. retry_after is how long to wait before another attempt."""

    def __init__(self, retry_after: float = 0.0):
        super().__init__("store_unavailable")
        self.retry_after = float(retry_after)


# The server ended the session: admin/crash shutdown, starting up, database dropped, idle timeout.
_SESSION_LOST = {"57P01", "57P02", "57P03", "57P04", "57P05"}
# One statement failed on a healthy session: canceled/statement_timeout, lock timeout, deadlock, serialization.
_QUERY_FAILED = {"57014", "55P03", "40P01", "40001"}


def _is_driver_error(exc: BaseException, names: tuple) -> bool:
    for cls in type(exc).__mro__:
        mod = getattr(cls, "__module__", "") or ""
        if cls.__name__ in names and (mod == "psycopg" or mod.startswith("psycopg.")):
            return True
    return False


def is_connection_error(exc: BaseException) -> bool:
    """True for a closed or broken psycopg session (not sqlite3.OperationalError). psycopg also files slow
    queries, lock timeouts and deadlocks under OperationalError; their SQLSTATE tells them apart. Errors
    raised by the client side (socket closed, connection refused) have no SQLSTATE."""
    if not _is_driver_error(exc, ("OperationalError", "InterfaceError")):
        return False
    state = getattr(exc, "sqlstate", None)
    return not state or state.startswith("08") or state in _SESSION_LOST


def is_query_failure(exc: BaseException) -> bool:
    """True when only this statement failed and the (rolled back) session is still good."""
    return _is_driver_error(exc, ("Error",)) and getattr(exc, "sqlstate", None) in _QUERY_FAILED


def backoff_delay(failures: int, base: float, cap: float) -> float:
    """Bounded exponential delay: base, 2*base, 4*base, ... capped."""
    exp = min(max(int(failures), 1) - 1, 16)
    return min(cap, base * (2 ** exp))


def _conn_unusable(conn) -> bool:
    """True when the driver reports the session closed or broken, or there is no session."""
    if conn is None:
        return True
    try:
        for name in ("closed", "broken"):
            value = getattr(conn, name, None)
            if value is True:
                return True
    except Exception:
        return True
    return False


class PostgresStore(BaseStore):
    ph = "%s"
    s = "audit."
    vs = "viewer."
    lock_sql = "SELECT pg_advisory_xact_lock(7361021)"
    ipcast = "::inet[]"
    # First retry is soon (a blip); a long outage backs off so we do not hammer Postgres.
    RECONNECT_BASE_SEC = 1.0
    RECONNECT_MAX_SEC = 60.0

    def __init__(self, dsn: str, *, connect=None, monotonic=None):
        import psycopg  # python3-psycopg; deploy step installs it only with John's OK
        self._psycopg = psycopg
        self.dsn = dsn
        self._connector = connect
        self._mono = monotonic or time.monotonic
        self._lock = threading.RLock()
        self._cond = threading.Condition()
        self._last_notified = 0
        self._down = False
        self._logged = False
        self._failures = 0
        self._next_try = 0.0
        self.conn = None
        self._open()  # a bad DSN at startup still crashes; systemd restarts the process

    def _open(self) -> None:
        old = self.conn
        self.conn = None
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        if self._connector is not None:
            self.conn = self._connector()
        else:
            self.conn = self._psycopg.connect(self.dsn, autocommit=False)

    def _close(self) -> None:
        conn = self.conn
        self.conn = None
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass

    def _log_lost(self, exc: BaseException) -> None:
        if self._logged:
            return
        self._logged = True
        # Type name only: driver text can include host details from the DSN.
        log.error("postgres connection lost (%s); reconnecting", type(exc).__name__)

    def _mark_down(self, exc: BaseException) -> None:
        self._close()
        self._log_lost(exc)
        # A second report of the same outage (query + handler) must not step the delay twice.
        if self._down and self._mono() < self._next_try:
            return
        self._failures += 1
        self._down = True
        self._next_try = self._mono() + backoff_delay(self._failures, self.RECONNECT_BASE_SEC, self.RECONNECT_MAX_SEC)

    def _mark_up(self) -> None:
        if self._logged:
            log.info("postgres connection restored")
        self._logged = False
        self._down = False
        self._failures = 0
        self._next_try = 0.0

    def retry_after(self) -> float:
        with self._lock:
            if not self._down:
                return 0.0
            return max(0.0, self._next_try - self._mono())

    def _reconnect_locked(self, exc: BaseException | None) -> float:
        """Caller holds self._lock. Returns seconds until the next attempt (0 if connected)."""
        if exc is not None:
            self._mark_down(exc)
        if not _conn_unusable(self.conn):
            return 0.0
        if self._down and self._mono() < self._next_try:
            return max(0.0, self._next_try - self._mono())
        try:
            self._open()
        except Exception as err:
            self._mark_down(err)
            return max(0.0, self._next_try - self._mono())
        self._mark_up()
        return 0.0

    def reconnect(self, exc: BaseException | None = None) -> float:
        """Close a dead session and open a new one, with bounded exponential backoff.

        Safe to call from a request handler. A failed attempt is not retried inside the
        same call: the agent keeps the batch in its spool and PUTs it again. Ingest treats
        an exact resend as a duplicate, so a commit that landed before the socket died is
        not stored twice.
        """
        with self._lock:
            return self._reconnect_locked(exc)

    def _ensure(self) -> None:
        if not _conn_unusable(self.conn):
            return
        delay = self._reconnect_locked(None)
        if _conn_unusable(self.conn):
            raise StoreUnavailable(delay if delay > 0 else self.retry_after())

    def _rollback_quiet(self) -> None:
        conn = self.conn
        if _conn_unusable(conn):
            return
        try:
            conn.rollback()
        except Exception:
            return

    def _fail_if_disconnected(self, exc: Exception) -> None:
        if is_connection_error(exc) or (_is_driver_error(exc, ("Error",)) and _conn_unusable(self.conn)):
            raise StoreUnavailable(self._reconnect_locked(exc)) from exc

    @contextmanager
    def read(self):
        with self._lock:
            self._ensure()
            try:
                with self.conn.cursor() as cur:
                    try:
                        yield cur
                    finally:
                        self._rollback_quiet()
            except Exception as exc:
                self._fail_if_disconnected(exc)
                raise

    @contextmanager
    def write(self):
        with self._lock:
            self._ensure()
            try:
                with self.conn.cursor() as cur:
                    try:
                        yield cur
                        self.conn.commit()
                    except BaseException:
                        self._rollback_quiet()
                        raise
            except Exception as exc:
                # Do not retry the statement. The commit may have landed; the caller resends
                # and ingest drops exact duplicates.
                self._fail_if_disconnected(exc)
                raise

    def _ips(self, ips):
        return list(ips or [])

    def _ips_out(self, v):
        return [str(x) for x in (v or [])]

    def _advance_head(self, cur, seq, h):
        pass  # audit.check_chain() (SECURITY DEFINER) advances the head; ingest has no UPDATE on it

    def _search_clause(self, q: str):
        return "search @@ websearch_to_tsquery('simple', ?)", [q[:300]]

    def _notify(self, seq: int) -> None:
        pass  # AFTER INSERT trigger issues pg_notify('audit_new', ingest_seq)

    def _listener(self) -> None:
        """One LISTEN connection per process; fans out to every waiting SSE stream.

        Separate from the query connection, so a drop here does not step the ingest backoff.
        Loss and recovery are each logged once per outage.
        """
        failures = 0
        logged = False
        while True:
            try:
                conn = self._psycopg.connect(self.dsn, autocommit=True)
                conn.execute("LISTEN audit_new")
                if logged:
                    log.info("postgres listen connection restored")
                    logged = False
                failures = 0
                for n in conn.notifies():
                    try:
                        seq = int(n.payload)
                    except ValueError:
                        continue
                    with self._cond:
                        self._last_notified = max(self._last_notified, seq)
                        self._cond.notify_all()
            except Exception as exc:
                failures += 1
                if not logged:
                    log.error("postgres listen connection lost (%s); reconnecting", type(exc).__name__)
                    logged = True
                time.sleep(backoff_delay(failures, self.RECONNECT_BASE_SEC, self.RECONNECT_MAX_SEC))

    def wait_for_new(self, after_seq: int, timeout: float) -> bool:
        with self._cond:
            if not getattr(self, "_listener_started", False):
                self._listener_started = True
                threading.Thread(target=self._listener, daemon=True).start()
            if self._last_notified > after_seq:
                return True
            self._cond.wait(timeout=timeout)
            if self._last_notified > after_seq:
                return True
        return self.central_head()[0] > after_seq
