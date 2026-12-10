-- NullAudit schema v1. DEPLOY STEP, run ONLY with John's OK:
--   sudo -u postgres psql -d nullaudit -v ON_ERROR_STOP=1 -f 001_nullaudit_schema.sql
-- Append-only is enforced three ways: grants (no UPDATE/DELETE/TRUNCATE for any login role on
-- evidence tables), BEFORE UPDATE/DELETE/TRUNCATE triggers, and a chain-guard trigger that
-- recomputes every hash before a row is accepted. Owner/superuser can still override; that is
-- what the hash chains and off-server checkpoints detect.
BEGIN;
SET ROLE audit_owner;

CREATE SCHEMA audit;
CREATE SCHEMA viewer;
REVOKE ALL ON SCHEMA audit, viewer FROM PUBLIC;

-- ============ servers ============
CREATE TABLE audit.servers (
  server_id      text PRIMARY KEY CHECK (server_id ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
  display_name   text NOT NULL,
  machine_id     text,
  os_family      text NOT NULL CHECK (os_family IN ('linux','windows','android','other')),
  agent_pubkey   bytea NOT NULL CHECK (length(agent_pubkey) = 32),
  allowed_ips    inet[] NOT NULL DEFAULT '{}',     -- tailnet IPs this server may ship from
  tailscale_node_id text,
  registered_at  timestamptz NOT NULL DEFAULT now(),
  registered_by  text NOT NULL
);
CREATE TABLE audit.server_facts (               -- append-only host snapshots
  fact_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  server_id     text NOT NULL REFERENCES audit.servers,
  observed_at   timestamptz NOT NULL DEFAULT now(),
  host          jsonb NOT NULL
);
CREATE TABLE audit.server_status (              -- health only, mutable, not evidence
  server_id        text PRIMARY KEY REFERENCES audit.servers,
  last_seen        timestamptz,
  last_server_seq  bigint,
  last_entry_hash  bytea,
  last_heartbeat   timestamptz,
  state            text NOT NULL DEFAULT 'ok',
  note             text
);

-- ============ central chain head ============
CREATE TABLE audit.chain_head (
  id         boolean PRIMARY KEY DEFAULT true CHECK (id),
  last_seq   bigint NOT NULL,
  last_hash  bytea  NOT NULL
);
-- genesis = SHA-256("nullaudit/central-genesis/v1")
INSERT INTO audit.chain_head VALUES
  (true, 0, decode('a2bc642d40f28f367e3d9f268b73fea6db9f47effece0b0b673ee69961f27261','hex'));

-- ============ events ============
CREATE TABLE audit.events (
  ingest_seq      bigint PRIMARY KEY,
  event_id        uuid   NOT NULL UNIQUE,
  server_id       text   NOT NULL REFERENCES audit.servers,
  stream          text,
  integrity       text   NOT NULL CHECK (integrity IN ('chained','imported')),
  server_seq      bigint,
  ts_utc          timestamptz NOT NULL,
  ts_received     timestamptz NOT NULL,
  clock_skew_ms   integer,
  actor_id        text NOT NULL,
  actor_kind      text NOT NULL CHECK (actor_kind IN ('admin','editor','relay','system','external','unknown')),
  actor_role      text NOT NULL,
  identity_source text NOT NULL,
  identity_ref    text,
  on_behalf_of    text,
  action          text NOT NULL,
  category        text,
  target_type     text,
  target          text,
  project         text,
  job_id          text,
  session_id      text,
  src_ip          text,
  reason          text,
  result          text,
  destructive     boolean NOT NULL DEFAULT false,
  approval_state  text CHECK (approval_state IN ('not_required','proposed','awaiting_admin','approved','rejected')),
  approval_ref    uuid,
  caused_by       uuid,
  summary         text,
  details         jsonb NOT NULL DEFAULT '{}',
  redaction       jsonb,
  host            jsonb NOT NULL,
  source          jsonb,
  pii             boolean NOT NULL DEFAULT false,
  canon_version   smallint NOT NULL DEFAULT 1,
  canonical       text   NOT NULL,
  prev_hash       bytea,
  entry_hash      bytea  NOT NULL CHECK (length(entry_hash) = 32),
  source_sig      bytea,
  central_prev_hash bytea NOT NULL,
  central_hash    bytea  NOT NULL CHECK (length(central_hash) = 32),
  central_meta    text   NOT NULL,
  legacy_source_id text,
  legacy_locator   text,
  legacy_line_sha256 bytea,
  search tsvector GENERATED ALWAYS AS (
    to_tsvector('simple'::regconfig,
      coalesce(summary,'')||' '||coalesce(action,'')||' '||coalesce(actor_id,'')||' '||
      coalesce(target,'')||' '||coalesce(project,'')||' '||coalesce(job_id,'')||' '||
      coalesce(reason,'')||' '||coalesce(result,'')||' '||coalesce(server_id,'')||' '||
      coalesce(stream,'')||' '||left(details::text, 200000))
  ) STORED,
  CHECK ((integrity='chained'  AND server_seq IS NOT NULL AND prev_hash IS NOT NULL AND source_sig IS NOT NULL)
      OR (integrity='imported' AND server_seq IS NULL AND legacy_source_id IS NOT NULL))
);
CREATE UNIQUE INDEX events_server_seq_uq ON audit.events (server_id, server_seq) WHERE server_seq IS NOT NULL;
CREATE UNIQUE INDEX events_legacy_uq ON audit.events (legacy_source_id, legacy_locator, legacy_line_sha256)
  WHERE legacy_source_id IS NOT NULL;
CREATE INDEX events_time_idx    ON audit.events (ts_utc DESC, ingest_seq DESC);
CREATE INDEX events_server_idx  ON audit.events (server_id, ingest_seq DESC);
CREATE INDEX events_actor_idx   ON audit.events (actor_id, ingest_seq DESC);
CREATE INDEX events_job_idx     ON audit.events (job_id, ingest_seq) WHERE job_id IS NOT NULL;
CREATE INDEX events_action_idx  ON audit.events (action, ingest_seq DESC);
CREATE INDEX events_result_idx  ON audit.events (result, ingest_seq DESC) WHERE result <> 'ok';
CREATE INDEX events_destr_idx   ON audit.events (ingest_seq DESC) WHERE destructive;
CREATE INDEX events_fts_idx     ON audit.events USING GIN (search);
CREATE INDEX events_details_idx ON audit.events USING GIN (details jsonb_path_ops);

CREATE VIEW audit.v_events AS
  SELECT e.*, (e.ts_utc AT TIME ZONE 'America/New_York') AS ts_et FROM audit.events e;

-- ============ tags / saved views (mutable, not evidence) ============
CREATE TABLE viewer.event_tags (
  event_seq    bigint NOT NULL REFERENCES audit.events(ingest_seq),
  tag          text   NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9:._/@-]{0,63}$'),
  source       text   NOT NULL CHECK (source IN ('auto','manual')),
  rule_version smallint,
  added_by     text   NOT NULL,
  added_at     timestamptz NOT NULL DEFAULT now(),
  removed_by   text,
  removed_at   timestamptz,
  PRIMARY KEY (event_seq, tag)
);
CREATE INDEX event_tags_tag_idx ON viewer.event_tags (tag, event_seq DESC) WHERE removed_at IS NULL;
CREATE TABLE viewer.saved_views (
  view_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner      text NOT NULL, name text NOT NULL, filter jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (owner, name)
);

-- ============ checkpoints, witnesses ============
CREATE TABLE audit.checkpoints (
  checkpoint_id  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  created_at     timestamptz NOT NULL,
  central_seq    bigint NOT NULL,
  central_hash   bytea  NOT NULL,
  server_heads   jsonb  NOT NULL,
  body           text   NOT NULL,          -- exact JCS text that was signed
  key_id         text   NOT NULL,
  signature      bytea  NOT NULL
);
CREATE TABLE audit.checkpoint_witnesses (
  checkpoint_id  bigint NOT NULL REFERENCES audit.checkpoints,
  witness_id     text   NOT NULL,          -- 'nullwin1', 'github:<repo>', 'local'
  witnessed_at   timestamptz NOT NULL DEFAULT now(),
  location_ref   text,
  PRIMARY KEY (checkpoint_id, witness_id)
);

-- ============ legacy import ============
CREATE TABLE audit.legacy_sources (
  legacy_source_id text PRIMARY KEY,
  server_id   text NOT NULL REFERENCES audit.servers,
  path        text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('jsonl','json','sqlite_table','text')),
  adapter     text NOT NULL,
  adapter_version text NOT NULL,
  registered_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE audit.legacy_cursors (              -- the only mutable import state
  legacy_source_id text PRIMARY KEY REFERENCES audit.legacy_sources,
  file_inode text, head_line_sha256 bytea,
  last_offset bigint NOT NULL DEFAULT 0, last_row_id bigint,
  last_snapshot_sha256 bytea, last_run_at timestamptz
);

-- ============ append-only enforcement ============
CREATE FUNCTION audit.deny_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit.% is append-only: % denied', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END $$;
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['events','servers','server_facts','checkpoints','checkpoint_witnesses','legacy_sources'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON audit.%I FOR EACH ROW EXECUTE FUNCTION audit.deny_mutation()', t||'_no_mut', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON audit.%I FOR EACH STATEMENT EXECUTE FUNCTION audit.deny_mutation()', t||'_no_trunc', t);
  END LOOP;
END $$;
-- chain_head moves only through the chain guard below; nobody may delete or truncate it.
CREATE TRIGGER chain_head_no_del BEFORE DELETE ON audit.chain_head FOR EACH ROW EXECUTE FUNCTION audit.deny_mutation();
CREATE TRIGGER chain_head_no_trunc BEFORE TRUNCATE ON audit.chain_head FOR EACH STATEMENT EXECUTE FUNCTION audit.deny_mutation();
-- manual tags: only removed_by/removed_at may change, and never back.
CREATE FUNCTION viewer.tag_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'tags are never deleted; set removed_at' USING ERRCODE='42501'; END IF;
  IF NEW.event_seq <> OLD.event_seq OR NEW.tag <> OLD.tag OR NEW.source <> OLD.source
     OR NEW.added_by <> OLD.added_by OR NEW.added_at <> OLD.added_at OR OLD.removed_at IS NOT NULL THEN
    RAISE EXCEPTION 'only a single removal may be recorded on a tag' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER event_tags_guard BEFORE UPDATE OR DELETE ON viewer.event_tags FOR EACH ROW EXECUTE FUNCTION viewer.tag_guard();

-- Chain guard: recompute the entry hash, the per-server link and the central link inside the
-- database before a row is accepted, then advance chain_head. SECURITY DEFINER so the ingest
-- role never needs UPDATE on chain_head: the head can only move by inserting a valid row.
CREATE FUNCTION audit.check_chain() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit AS $$
DECLARE
  h audit.chain_head%ROWTYPE;
  prev bytea;
  c jsonb := NEW.canonical::jsonb;
  m jsonb := NEW.central_meta::jsonb;
BEGIN
  SELECT * INTO h FROM audit.chain_head FOR UPDATE;
  IF NEW.ingest_seq <> h.last_seq + 1 OR NEW.central_prev_hash <> h.last_hash THEN
    RAISE EXCEPTION 'central chain mismatch at %', NEW.ingest_seq;
  END IF;
  IF sha256('\x6e756c6c61756469742f763100'::bytea || convert_to(NEW.canonical, 'UTF8')) <> NEW.entry_hash THEN
    RAISE EXCEPTION 'entry_hash does not match canonical text at %', NEW.ingest_seq;
  END IF;
  IF (m->>'ingest_seq')::bigint <> NEW.ingest_seq OR (m->>'server_id') <> NEW.server_id THEN
    RAISE EXCEPTION 'central_meta does not describe row %', NEW.ingest_seq;
  END IF;
  IF sha256('\x6e756c6c61756469742f63656e7472616c2f763100'::bytea || NEW.central_prev_hash || NEW.entry_hash
            || convert_to(NEW.central_meta, 'UTF8')) <> NEW.central_hash THEN
    RAISE EXCEPTION 'central_hash mismatch at %', NEW.ingest_seq;
  END IF;
  IF (c->>'event_id')::uuid <> NEW.event_id OR (c->>'action') <> NEW.action
     OR coalesce(c->>'actor_id','') <> NEW.actor_id THEN
    RAISE EXCEPTION 'projected columns differ from canonical text at %', NEW.ingest_seq;
  END IF;
  IF NEW.integrity = 'chained' THEN
    IF (c->>'server_id') <> NEW.server_id OR (c->>'server_seq')::bigint <> NEW.server_seq
       OR decode(c->>'prev_hash','hex') <> NEW.prev_hash THEN
      RAISE EXCEPTION 'chain fields differ from canonical text at %', NEW.ingest_seq;
    END IF;
    IF NEW.server_seq = 1 THEN
      prev := sha256('\x6e756c6c61756469742f7365727665722d67656e657369732f763100'::bytea || convert_to(NEW.server_id,'UTF8'));
    ELSE
      SELECT entry_hash INTO prev FROM audit.events WHERE server_id = NEW.server_id AND server_seq = NEW.server_seq - 1;
    END IF;
    IF prev IS DISTINCT FROM NEW.prev_hash THEN
      RAISE EXCEPTION 'server chain mismatch % #%', NEW.server_id, NEW.server_seq;
    END IF;
  END IF;
  UPDATE audit.chain_head SET last_seq = NEW.ingest_seq, last_hash = NEW.central_hash;
  RETURN NEW;
END $$;
CREATE TRIGGER events_chain BEFORE INSERT ON audit.events FOR EACH ROW EXECUTE FUNCTION audit.check_chain();
REVOKE ALL ON FUNCTION audit.check_chain() FROM PUBLIC;

-- New-row signal for the SSE stream (payload = ingest_seq only; readers fetch the row).
CREATE FUNCTION audit.notify_new() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN PERFORM pg_notify('audit_new', NEW.ingest_seq::text); RETURN NULL; END $$;
CREATE TRIGGER events_notify AFTER INSERT ON audit.events FOR EACH ROW EXECUTE FUNCTION audit.notify_new();

-- ============ grants ============
GRANT USAGE ON SCHEMA audit, viewer TO audit_ingest, audit_reader, audit_viewer;
GRANT SELECT, INSERT ON audit.events, audit.server_facts, audit.checkpoints,
                        audit.checkpoint_witnesses, audit.legacy_sources TO audit_ingest;
GRANT SELECT ON audit.servers, audit.chain_head TO audit_ingest;
GRANT SELECT, INSERT, UPDATE ON audit.server_status, audit.legacy_cursors TO audit_ingest;
GRANT SELECT, INSERT ON viewer.event_tags TO audit_ingest;           -- auto tags only
GRANT SELECT ON ALL TABLES IN SCHEMA audit  TO audit_reader;           -- John and bots: read-only
GRANT SELECT ON ALL TABLES IN SCHEMA viewer TO audit_reader;
GRANT SELECT ON audit.events, audit.v_events TO audit_viewer;
GRANT SELECT, INSERT ON viewer.event_tags, viewer.saved_views TO audit_viewer;
GRANT UPDATE (removed_by, removed_at) ON viewer.event_tags TO audit_viewer;
-- No login role has UPDATE/DELETE/TRUNCATE on audit.events or any other evidence table.

RESET ROLE;
-- Role settings need superuser/CREATEROLE, so they run after RESET ROLE (as the installing superuser).
ALTER ROLE audit_reader SET default_transaction_read_only = on;
ALTER ROLE audit_reader SET statement_timeout = '5s';
COMMIT;
