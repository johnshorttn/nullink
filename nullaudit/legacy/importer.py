"""Read-only import of today's audit files into the central store as integrity='imported'.

Originals are never modified, moved, locked or deleted: files are opened O_RDONLY and SQLite
databases with mode=ro. Each run first records a chained-by-central-chain 'legacy.snapshot'
row (file inode, size, first-line hash, whole-file SHA-256), so the file's content at import
time is anchored. Rows are idempotent on (legacy_source_id, locator, line sha256). If a file
shrank or its first line changed, the importer does not guess: it records
'legacy.source_changed' (tag tamper-suspected) and re-snapshots.

Usage (deploy step, with John's OK; runs on the main VPS as nullaudit-collector):
  python3 -m nullaudit.legacy.importer --config /etc/nullaudit/legacy.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from nullaudit import chain
from nullaudit.canon import canonicalize
from nullaudit.collector.store import project
from nullaudit.collector.tags import auto_tags
from nullaudit.event import Roles, normalize, uuid7
from nullaudit.legacy.adapters import ADAPTER_VERSION, adapt
from nullaudit.redact import Redactor

LEGACY_MARK = "not chained (legacy)"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Importer:
    def __init__(self, store, server_id: str, host: dict, redactor: Redactor | None = None,
                 roles: Roles | None = None):
        self.store = store
        self.server_id = server_id
        self.host = host
        self.redactor = redactor or Redactor()
        self.roles = roles or Roles()

    def _row(self, ev: dict, sid: str, locator: str, line_sha: bytes) -> dict:
        core = normalize(ev, self.redactor, self.roles)
        core.update(event_id=uuid7(), server_id=self.server_id, host=self.host,
                    integrity="imported", legacy={"source": sid, "locator": locator, "line_sha256": line_sha.hex(),
                                                  "note": LEGACY_MARK})
        core["tags"] = sorted(set((core.get("tags") or []) + ["source:legacy"]))
        canonical = canonicalize({k: v for k, v in core.items() if v is not None})
        row = project(json.loads(canonical), integrity="imported", ts_received=_now())
        row.update(canonical=canonical, entry_hash=chain.entry_hash(canonical), prev_hash=None, source_sig=None,
                   legacy_source_id=sid, legacy_locator=locator, legacy_line_sha256=line_sha)
        return row

    def _meta_event(self, action: str, sid: str, summary: str, details: dict, tags: list[str]) -> None:
        ev = {"action": action, "actor_id": "system:importer", "actor_kind": "system", "identity_source": "agent",
              "category": "audit_meta", "result": "info", "target_type": "legacy_source", "target": sid,
              "summary": summary, "details": details, "tags": tags}
        snap_sha = hashlib.sha256(json.dumps(details, sort_keys=True).encode()).digest()
        self._append([self._row(ev, sid, f"{action}:{_now()}", snap_sha)])

    def _append(self, rows: list[dict]) -> None:
        if rows:
            self.store.append(rows, rows[0]["ts_received"], tagger=lambda r: auto_tags(r))

    def import_jsonl(self, sid: str, path: str, adapter: str, batch: int = 200) -> dict:
        p = Path(path)
        self.store.register_legacy_source(sid, self.server_id, str(p), "jsonl", adapter, ADAPTER_VERSION)
        cur = self.store.legacy_cursor(sid) or {}
        fd = os.open(p, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            with os.fdopen(fd, "rb", closefd=False) as f:
                whole = hashlib.sha256()
                first_line = f.readline()
                whole.update(first_line)
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    whole.update(chunk)
                head_sha = hashlib.sha256(first_line).digest()
                snap = {"path": str(p), "inode": str(st.st_ino), "size": st.st_size,
                        "head_line_sha256": head_sha.hex(), "snapshot_sha256": whole.hexdigest()}
                start = int(cur.get("last_offset") or 0)
                changed = (cur.get("head_line_sha256") is not None and bytes(cur["head_line_sha256"]) != head_sha) \
                    or st.st_size < start or (cur.get("file_inode") and cur.get("file_inode") != str(st.st_ino))
                if changed:
                    self._meta_event("legacy.source_changed", sid,
                                     f"{p.name} shrank, rotated or had its first line changed since the last import.",
                                     {**snap, "seq_from": start}, ["tamper-suspected"])
                    start = 0
                self._meta_event("legacy.snapshot", sid, f"Snapshot of {p.name} before import ({st.st_size} bytes).",
                                 snap, ["source:legacy"])
                f.seek(start)
                offset = start
                rows, n, bad = [], 0, 0
                while True:
                    line = f.readline()
                    if not line or not line.endswith(b"\n"):
                        break  # stop at a partial last line; the next run picks it up
                    loc = f"offset:{offset}"
                    offset += len(line)
                    raw = line.strip()
                    if not raw:
                        continue
                    lsha = hashlib.sha256(raw).digest()
                    if self.store.legacy_seen(sid, loc, lsha):
                        continue
                    try:
                        rec = json.loads(raw)
                        if not isinstance(rec, dict):
                            raise ValueError
                    except ValueError:
                        rec = {"event": "unparsed_line", "line": raw.decode("utf-8", "replace")}
                        bad += 1
                    ev = adapt(adapter, rec, self.server_id)
                    ev["source"] = {"name": sid, "file": str(p), "offset": offset - len(line)}
                    rows.append(self._row(ev, sid, loc, lsha))
                    n += 1
                    if len(rows) >= batch:
                        self._append(rows)
                        rows = []
                self._append(rows)
                self.store.set_legacy_cursor(sid, last_offset=offset, file_inode=str(st.st_ino),
                                             head_line_sha256=head_sha, last_snapshot_sha256=bytes.fromhex(snap["snapshot_sha256"]),
                                             last_run_at=_now())
                return {"source": sid, "imported": n, "unparsed": bad, "offset": offset}
        finally:
            os.close(fd)

    def import_json_array(self, sid: str, path: str, adapter: str) -> dict:
        """For files holding one JSON array (WorkspaceLauncher audit-log.json)."""
        p = Path(path)
        self.store.register_legacy_source(sid, self.server_id, str(p), "json", adapter, ADAPTER_VERSION)
        data = Path(p).read_bytes()
        items = json.loads(data)
        rows = []
        for i, rec in enumerate(items if isinstance(items, list) else []):
            raw = json.dumps(rec, sort_keys=True).encode()
            lsha = hashlib.sha256(raw).digest()
            loc = f"index:{i}"
            if self.store.legacy_seen(sid, loc, lsha):
                continue
            rows.append(self._row(adapt(adapter, rec if isinstance(rec, dict) else {"value": rec}), sid, loc, lsha))
        self._append(rows)
        return {"source": sid, "imported": len(rows)}

    def import_sqlite(self, sid: str, db_path: str, table: str, adapter: str, id_col: str = "id") -> dict:
        """Reads ONE audit table read-only (mode=ro). Never touches prompts/outputs tables."""
        if not table.isidentifier() or not id_col.isidentifier():
            raise ValueError("bad table/column name")
        self.store.register_legacy_source(sid, self.server_id, f"{db_path}#{table}", "sqlite_table", adapter, ADAPTER_VERSION)
        cur = self.store.legacy_cursor(sid) or {}
        last = int(cur.get("last_row_id") or 0)
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            con.row_factory = sqlite3.Row
            got = con.execute(f"SELECT * FROM {table} WHERE {id_col} > ? ORDER BY {id_col}", (last,)).fetchall()
        finally:
            con.close()
        rows = []
        for r in got:
            rec = dict(r)
            raw = json.dumps(rec, sort_keys=True, default=str).encode()
            lsha = hashlib.sha256(raw).digest()
            loc = f"row:{rec[id_col]}"
            if self.store.legacy_seen(sid, loc, lsha):
                continue
            ev = adapt(adapter, rec)
            ev["source"] = {"name": sid, "table": table, "rowid": rec[id_col]}
            rows.append(self._row(ev, sid, loc, lsha))
            last = max(last, int(rec[id_col]))
        self._append(rows)
        self.store.set_legacy_cursor(sid, last_row_id=last, last_run_at=_now())
        return {"source": sid, "imported": len(rows), "last_row_id": last}


def main(argv=None) -> None:  # pragma: no cover - deploy wiring
    from nullaudit.collector.store import PostgresStore, SQLiteStore
    from nullaudit.hostinfo import host_envelope
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    cfg = json.loads(Path(a.config).read_text())
    st = cfg["store"]
    store = PostgresStore(Path(st["dsn_file"]).read_text().strip()) if st["type"] == "postgres" else SQLiteStore(st["path"])
    imp = Importer(store, cfg["server_id"], host_envelope(cfg.get("host") or {"server_id": cfg["server_id"]}))
    for s in cfg["sources"]:
        if not Path(s["path"].split("#")[0]).exists():
            print(json.dumps({"source": s["id"], "skipped": "missing"}))
            continue
        if s["kind"] == "jsonl":
            print(json.dumps(imp.import_jsonl(s["id"], s["path"], s["adapter"])))
        elif s["kind"] == "json":
            print(json.dumps(imp.import_json_array(s["id"], s["path"], s["adapter"])))
        else:
            print(json.dumps(imp.import_sqlite(s["id"], s["path"], s["table"], s["adapter"], s.get("id_col", "id"))))


if __name__ == "__main__":  # pragma: no cover
    main()
