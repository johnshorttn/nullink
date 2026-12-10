-- SQLite variant of the central store: used by the tests and as the documented fallback
-- if John does not want Postgres. Same columns as 001_nullaudit_schema.sql. SQLite has no
-- roles, so append-only rests on these triggers + OS file permissions (one owner, 0600) +
-- the hash chains/checkpoints. The application code also refuses UPDATE/DELETE.
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS servers (
  server_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, machine_id TEXT, os_family TEXT NOT NULL,
  agent_pubkey BLOB NOT NULL, allowed_ips TEXT NOT NULL DEFAULT '[]', tailscale_node_id TEXT,
  registered_at TEXT NOT NULL, registered_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS server_facts (fact_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL,
  observed_at TEXT NOT NULL, host TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS server_status (server_id TEXT PRIMARY KEY, last_seen TEXT, last_server_seq INTEGER,
  last_entry_hash BLOB, last_heartbeat TEXT, state TEXT NOT NULL DEFAULT 'ok', note TEXT);
CREATE TABLE IF NOT EXISTS chain_head (id INTEGER PRIMARY KEY CHECK (id=1), last_seq INTEGER NOT NULL, last_hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  ingest_seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, server_id TEXT NOT NULL, stream TEXT,
  integrity TEXT NOT NULL CHECK (integrity IN ('chained','imported')), server_seq INTEGER,
  ts_utc TEXT NOT NULL, ts_received TEXT NOT NULL, clock_skew_ms INTEGER,
  actor_id TEXT NOT NULL, actor_kind TEXT NOT NULL, actor_role TEXT NOT NULL, identity_source TEXT NOT NULL,
  identity_ref TEXT, on_behalf_of TEXT, action TEXT NOT NULL, category TEXT, target_type TEXT, target TEXT,
  project TEXT, job_id TEXT, session_id TEXT, src_ip TEXT, reason TEXT, result TEXT,
  destructive INTEGER NOT NULL DEFAULT 0, approval_state TEXT, approval_ref TEXT, caused_by TEXT,
  summary TEXT, details TEXT NOT NULL DEFAULT '{}', redaction TEXT, host TEXT NOT NULL, source TEXT,
  pii INTEGER NOT NULL DEFAULT 0, canon_version INTEGER NOT NULL DEFAULT 1, canonical TEXT NOT NULL,
  prev_hash BLOB, entry_hash BLOB NOT NULL, source_sig BLOB, central_prev_hash BLOB NOT NULL,
  central_hash BLOB NOT NULL, central_meta TEXT NOT NULL,
  legacy_source_id TEXT, legacy_locator TEXT, legacy_line_sha256 BLOB);
CREATE UNIQUE INDEX IF NOT EXISTS events_server_seq_uq ON events(server_id, server_seq) WHERE server_seq IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS events_legacy_uq ON events(legacy_source_id, legacy_locator, legacy_line_sha256)
  WHERE legacy_source_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_time_idx ON events(ts_utc DESC, ingest_seq DESC);
CREATE INDEX IF NOT EXISTS events_actor_idx ON events(actor_id, ingest_seq DESC);
CREATE INDEX IF NOT EXISTS events_job_idx ON events(job_id, ingest_seq);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(body, content='', tokenize='unicode61');
CREATE TABLE IF NOT EXISTS event_tags (event_seq INTEGER NOT NULL, tag TEXT NOT NULL, source TEXT NOT NULL,
  rule_version INTEGER, added_by TEXT NOT NULL, added_at TEXT NOT NULL, removed_by TEXT, removed_at TEXT,
  PRIMARY KEY (event_seq, tag));
CREATE TABLE IF NOT EXISTS saved_views (view_id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
  name TEXT NOT NULL, filter TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(owner, name));
CREATE TABLE IF NOT EXISTS checkpoints (checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
  central_seq INTEGER NOT NULL, central_hash BLOB NOT NULL, server_heads TEXT NOT NULL, body TEXT NOT NULL,
  key_id TEXT NOT NULL, signature BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoint_witnesses (checkpoint_id INTEGER NOT NULL, witness_id TEXT NOT NULL,
  witnessed_at TEXT NOT NULL, location_ref TEXT, PRIMARY KEY (checkpoint_id, witness_id));
CREATE TABLE IF NOT EXISTS legacy_sources (legacy_source_id TEXT PRIMARY KEY, server_id TEXT NOT NULL, path TEXT NOT NULL,
  kind TEXT NOT NULL, adapter TEXT NOT NULL, adapter_version TEXT NOT NULL, registered_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS legacy_cursors (legacy_source_id TEXT PRIMARY KEY, file_inode TEXT, head_line_sha256 BLOB,
  last_offset INTEGER NOT NULL DEFAULT 0, last_row_id INTEGER, last_snapshot_sha256 BLOB, last_run_at TEXT);
CREATE TRIGGER IF NOT EXISTS events_no_upd BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'audit.events is append-only: UPDATE denied'); END;
CREATE TRIGGER IF NOT EXISTS events_no_del BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'audit.events is append-only: DELETE denied'); END;
CREATE TRIGGER IF NOT EXISTS servers_no_upd BEFORE UPDATE ON servers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS servers_no_del BEFORE DELETE ON servers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS cp_no_upd BEFORE UPDATE ON checkpoints BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS cp_no_del BEFORE DELETE ON checkpoints BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS tags_no_del BEFORE DELETE ON event_tags BEGIN SELECT RAISE(ABORT, 'tags are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS head_no_del BEFORE DELETE ON chain_head BEGIN SELECT RAISE(ABORT, 'append-only'); END;
