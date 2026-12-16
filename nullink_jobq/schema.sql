-- Nullink job queue schema v2 (SQLite: tests and local runs). Production uses schema_pg.sql (Postgres).
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS principals(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('admin','bot','system')),
  display TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
  key_fp TEXT,                      -- fingerprint of the PUBLIC key (SHA256:...)
  pubkey TEXT,                      -- base64 raw Ed25519 public key (never a private key)
  key_label TEXT NOT NULL DEFAULT '', -- where the private key lives (a path/label, never the key)
  may_record_approval INTEGER NOT NULL DEFAULT 0 CHECK(may_record_approval IN (0,1)),
  availability TEXT NOT NULL DEFAULT 'available' CHECK(availability IN ('available','limited','offline')),
  avail_until REAL,
  created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS role_bindings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project TEXT NOT NULL,
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('project','module','worker')),
  scope_value TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('owner','project_lead','supervisor','co_lead','backup','worker','reviewer','security')),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','superseded','revoked')),
  created_by TEXT NOT NULL,
  created_at REAL NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  UNIQUE(project, scope_kind, scope_value, role, version),
  CHECK((scope_kind = 'project' AND scope_value = '') OR (scope_kind <> 'project' AND scope_value <> ''))
);
-- exactly one active holder per (project, scope, role): enforced by the database, not by code
CREATE UNIQUE INDEX IF NOT EXISTS one_active_binding
  ON role_bindings(project, scope_kind, scope_value, role) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  module TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,           -- the prompt itself is never stored here
  spec_ref TEXT NOT NULL DEFAULT '',   -- opaque pointer (branch, file, ticket id)
  spec_hash TEXT NOT NULL,             -- hash(project, module, title, prompt_hash); approvals bind to it
  revision INTEGER NOT NULL DEFAULT 1, -- optimistic concurrency counter
  state TEXT NOT NULL CHECK(state IN ('pending','awaiting_approval','ready','dispatched','running',
        'awaiting_review','blocked','paused','quarantined','succeeded','failed','cancelled','stopped')),
  block_reason TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 0,
  requires_approval INTEGER NOT NULL DEFAULT 0,
  requires_review INTEGER NOT NULL DEFAULT 0,
  requested_by TEXT NOT NULL,
  assigned_worker TEXT,                -- preferred worker (principal id); resolved again at dispatch
  last_worker TEXT,
  lock_key TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  failovers INTEGER NOT NULL DEFAULT 0,
  handoffs INTEGER NOT NULL DEFAULT 0,
  review_rounds INTEGER NOT NULL DEFAULT 0,
  requeues INTEGER NOT NULL DEFAULT 0,
  not_before REAL NOT NULL DEFAULT 0,
  blocked_since REAL,
  excluded TEXT NOT NULL DEFAULT '[]', -- principals skipped by failover
  lease_epoch INTEGER NOT NULL DEFAULT 0,
  paused_from TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  started_at REAL,
  finished_at REAL,
  last_heartbeat REAL,
  last_activity TEXT NOT NULL DEFAULT '',
  result_status TEXT,
  result_hash TEXT,
  artifact_ref TEXT,
  master_job_id TEXT UNIQUE,           -- link to the master worker's jobs table (same id)
  dispatch_mode TEXT NOT NULL DEFAULT 'queue' CHECK(dispatch_mode IN ('queue','shadow')),
  test_kind TEXT NOT NULL DEFAULT '' CHECK(test_kind IN ('','e2e','simulate_limit'))
);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, priority DESC, created_at);

CREATE TABLE IF NOT EXISTS job_deps(
  job_id TEXT NOT NULL REFERENCES jobs(id),
  depends_on TEXT NOT NULL REFERENCES jobs(id),
  PRIMARY KEY(job_id, depends_on),
  CHECK(job_id <> depends_on)
);

CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  spec_hash TEXT NOT NULL,
  approved_by TEXT NOT NULL,           -- always the administrator (John)
  approved_at REAL NOT NULL,
  recorded_by TEXT NOT NULL DEFAULT '', -- who carried it in: John's own UI key, or Morc for chat approvals
  channel TEXT NOT NULL DEFAULT 'admin_key' CHECK(channel IN ('nullink_ui','morc_chat','admin_key')),
  evidence_hash TEXT                    -- sha256 of the chat evidence (Morc path); never the text
);

CREATE TABLE IF NOT EXISTS leases(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  holder TEXT NOT NULL REFERENCES principals(id),
  epoch INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','released','expired','revoked')),
  attempt INTEGER,
  issued_at REAL NOT NULL,
  ack_deadline REAL NOT NULL,
  acked_at REAL,
  expires_at REAL NOT NULL,
  ended_at REAL,
  end_reason TEXT,
  binding_ref TEXT NOT NULL DEFAULT '',  -- which role binding (id@version) chose the holder at dispatch time
  UNIQUE(job_id, epoch)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_lease ON leases(job_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  lease_id INTEGER REFERENCES leases(id),
  epoch INTEGER NOT NULL DEFAULT 0,
  recipient TEXT NOT NULL REFERENCES principals(id),
  kind TEXT NOT NULL CHECK(kind IN ('dispatch','escalation','review')),
  binding_ref TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('pending','sent','acked','timeout','failed','superseded')),
  adapter TEXT,
  send_attempts INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  sent_at REAL,
  ack_deadline REAL,
  acked_at REAL,
  detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS wake_routes(
  principal_id TEXT NOT NULL REFERENCES principals(id),
  adapter TEXT NOT NULL,
  priority INTEGER NOT NULL,
  allow_unverified INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(principal_id, adapter)
);

CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender TEXT NOT NULL,
  event_id TEXT NOT NULL,
  type TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ts REAL NOT NULL,
  received_at REAL NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('accepted','rejected')),
  reject_reason TEXT,
  response TEXT,
  UNIQUE(sender, event_id),
  UNIQUE(sender, nonce)
);

CREATE TABLE IF NOT EXISTS completions(
  job_id TEXT NOT NULL REFERENCES jobs(id),
  epoch INTEGER NOT NULL,
  completion_key TEXT NOT NULL,
  result_status TEXT NOT NULL,
  result_hash TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY(job_id, epoch),
  UNIQUE(job_id, completion_key)
);

CREATE TABLE IF NOT EXISTS controls(
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('global','project')),
  scope_value TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('running','paused','stopped')),
  version INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at REAL NOT NULL,
  PRIMARY KEY(scope_kind, scope_value)
);

-- hash-chained, append-only audit trail (UPDATE and DELETE are refused by triggers)
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  actor TEXT NOT NULL,
  actor_kind TEXT NOT NULL,
  identity_source TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  job_id TEXT,
  reason TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT 'ok',
  detail TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_job ON audit(job_id, seq);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

-- the only surface the progress view may read (no events, leases, tokens, audit detail)
CREATE VIEW IF NOT EXISTS v_progress_jobs AS
  SELECT id, project, module, title, state, block_reason, priority, attempts, max_attempts, handoffs,
         assigned_worker, last_worker, created_at, started_at, finished_at, last_heartbeat, last_activity, revision,
         master_job_id, dispatch_mode, requires_approval, requires_review
  FROM jobs;
CREATE VIEW IF NOT EXISTS v_progress_deps AS SELECT job_id, depends_on FROM job_deps;
CREATE VIEW IF NOT EXISTS v_progress_controls AS SELECT scope_kind, scope_value, state FROM controls;
