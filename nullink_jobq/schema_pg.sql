-- Nullink job queue schema v2 for PostgreSQL 18 (database nullink_jobq). Applied by the migration
-- (sql/000_create_database_and_roles.sql then this file) as role jobq_owner. Mirrors schema.sql.
-- Times are UTC epoch seconds (double precision). Prompts, logs, tokens and keys are never stored.
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS principals(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('admin','bot','system')),
  display TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
  key_fp TEXT,
  pubkey TEXT,
  key_label TEXT NOT NULL DEFAULT '',
  may_record_approval INTEGER NOT NULL DEFAULT 0 CHECK(may_record_approval IN (0,1)),
  availability TEXT NOT NULL DEFAULT 'available' CHECK(availability IN ('available','limited','offline')),
  avail_until DOUBLE PRECISION,
  created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS role_bindings(
  id BIGSERIAL PRIMARY KEY,
  project TEXT NOT NULL,
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('project','module','worker')),
  scope_value TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('owner','project_lead','supervisor','co_lead','backup','worker','reviewer','security')),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','superseded','revoked')),
  created_by TEXT NOT NULL,
  created_at DOUBLE PRECISION NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  UNIQUE(project, scope_kind, scope_value, role, version),
  CHECK((scope_kind = 'project' AND scope_value = '') OR (scope_kind <> 'project' AND scope_value <> ''))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_binding
  ON role_bindings(project, scope_kind, scope_value, role) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  module TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,
  spec_ref TEXT NOT NULL DEFAULT '',
  spec_hash TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL CHECK(state IN ('pending','awaiting_approval','ready','dispatched','running',
        'awaiting_review','blocked','paused','quarantined','succeeded','failed','cancelled','stopped')),
  block_reason TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 0,
  requires_approval INTEGER NOT NULL DEFAULT 0,
  requires_review INTEGER NOT NULL DEFAULT 0,
  requested_by TEXT NOT NULL,
  assigned_worker TEXT,
  last_worker TEXT,
  lock_key TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  failovers INTEGER NOT NULL DEFAULT 0,
  handoffs INTEGER NOT NULL DEFAULT 0,
  review_rounds INTEGER NOT NULL DEFAULT 0,
  requeues INTEGER NOT NULL DEFAULT 0,
  not_before DOUBLE PRECISION NOT NULL DEFAULT 0,
  blocked_since DOUBLE PRECISION,
  excluded TEXT NOT NULL DEFAULT '[]',
  lease_epoch INTEGER NOT NULL DEFAULT 0,
  paused_from TEXT,
  created_at DOUBLE PRECISION NOT NULL,
  updated_at DOUBLE PRECISION NOT NULL,
  started_at DOUBLE PRECISION,
  finished_at DOUBLE PRECISION,
  last_heartbeat DOUBLE PRECISION,
  last_activity TEXT NOT NULL DEFAULT '',
  result_status TEXT,
  result_hash TEXT,
  artifact_ref TEXT,
  master_job_id TEXT UNIQUE,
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
  id BIGSERIAL PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  spec_hash TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  approved_at DOUBLE PRECISION NOT NULL,
  recorded_by TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'admin_key' CHECK(channel IN ('nullink_ui','morc_chat','admin_key')),
  evidence_hash TEXT
);

CREATE TABLE IF NOT EXISTS leases(
  id BIGSERIAL PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  holder TEXT NOT NULL REFERENCES principals(id),
  epoch INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','released','expired','revoked')),
  attempt INTEGER,
  issued_at DOUBLE PRECISION NOT NULL,
  ack_deadline DOUBLE PRECISION NOT NULL,
  acked_at DOUBLE PRECISION,
  expires_at DOUBLE PRECISION NOT NULL,
  ended_at DOUBLE PRECISION,
  end_reason TEXT,
  binding_ref TEXT NOT NULL DEFAULT '',
  UNIQUE(job_id, epoch)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_lease ON leases(job_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS deliveries(
  id BIGSERIAL PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  lease_id BIGINT REFERENCES leases(id),
  epoch INTEGER NOT NULL DEFAULT 0,
  recipient TEXT NOT NULL REFERENCES principals(id),
  kind TEXT NOT NULL CHECK(kind IN ('dispatch','escalation','review')),
  binding_ref TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('pending','sent','acked','timeout','failed','superseded')),
  adapter TEXT,
  send_attempts INTEGER NOT NULL DEFAULT 0,
  created_at DOUBLE PRECISION NOT NULL,
  sent_at DOUBLE PRECISION,
  ack_deadline DOUBLE PRECISION,
  acked_at DOUBLE PRECISION,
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
  id BIGSERIAL PRIMARY KEY,
  sender TEXT NOT NULL,
  event_id TEXT NOT NULL,
  type TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ts DOUBLE PRECISION NOT NULL,
  received_at DOUBLE PRECISION NOT NULL,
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
  created_at DOUBLE PRECISION NOT NULL,
  PRIMARY KEY(job_id, epoch),
  UNIQUE(job_id, completion_key)
);

CREATE TABLE IF NOT EXISTS controls(
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('global','project')),
  scope_value TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('running','paused','stopped')),
  version INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at DOUBLE PRECISION NOT NULL,
  PRIMARY KEY(scope_kind, scope_value)
);

-- hash-chained, append-only audit trail: UPDATE, DELETE and TRUNCATE are refused by triggers, and
-- the app role has no UPDATE/DELETE/TRUNCATE privilege on it either (see 000_create_database_and_roles.sql)
CREATE TABLE IF NOT EXISTS audit(
  seq BIGSERIAL PRIMARY KEY,
  ts DOUBLE PRECISION NOT NULL,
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

CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit is append-only';
END $$;
DROP TRIGGER IF EXISTS audit_no_update ON audit;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit FOR EACH ROW EXECUTE FUNCTION audit_append_only();
DROP TRIGGER IF EXISTS audit_no_delete ON audit;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit FOR EACH ROW EXECUTE FUNCTION audit_append_only();
DROP TRIGGER IF EXISTS audit_no_truncate ON audit;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();

CREATE OR REPLACE VIEW v_progress_jobs AS
  SELECT id, project, module, title, state, block_reason, priority, attempts, max_attempts, handoffs,
         assigned_worker, last_worker, created_at, started_at, finished_at, last_heartbeat, last_activity, revision,
         master_job_id, dispatch_mode, requires_approval, requires_review
  FROM jobs;
CREATE OR REPLACE VIEW v_progress_deps AS SELECT job_id, depends_on FROM job_deps;
CREATE OR REPLACE VIEW v_progress_controls AS SELECT scope_kind, scope_value, state FROM controls;

INSERT INTO meta(k, v) VALUES('schema_version', '2') ON CONFLICT (k) DO NOTHING;
