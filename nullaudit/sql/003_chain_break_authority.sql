-- NullAudit 003: chain-break acknowledgments need a root-recorded authority.
-- Why: with 002, the INSERT-only ingest role could insert a forged collector-labeled
-- integrity.chain_break row (the DB cannot verify Ed25519) and then a broken link it "acknowledged".
-- 003 adds audit.chain_break_authorizations, owned by audit_owner, append-only, with NO grants to
-- any login role; only root (postgres superuser -> SET ROLE audit_owner) writes it via
-- "nullaudit.cli authorize-chain-break". audit.check_chain() (SECURITY DEFINER) now requires a
-- matching authority row both for the collector's acknowledgment and for the broken link, and
-- refuses integrity.chain_break from any other server. Ingest stays INSERT-only; no grants change.
-- Apply: sudo -u postgres psql -d nullaudit -v ON_ERROR_STOP=1 -f 003_chain_break_authority.sql
-- Roll back the function with 003_chain_break_authority_rollback.sql (the table is kept: evidence).
BEGIN;
SET LOCAL ROLE audit_owner;
CREATE TABLE IF NOT EXISTS audit.chain_break_authorizations (
  auth_id            uuid PRIMARY KEY,
  server_id          text NOT NULL REFERENCES audit.servers(server_id),
  server_seq         bigint NOT NULL CHECK (server_seq >= 2),
  expected_prev_hash bytea NOT NULL CHECK (length(expected_prev_hash) = 32),
  actual_prev_hash   bytea NOT NULL CHECK (length(actual_prev_hash) = 32),
  entry_hash         bytea NOT NULL CHECK (length(entry_hash) = 32),
  reason             text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
  authorized_by      text NOT NULL,
  authorized_at      timestamptz NOT NULL DEFAULT now(),
  recorded_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (server_id, server_seq),
  CHECK (expected_prev_hash <> actual_prev_hash)
);
REVOKE ALL ON audit.chain_break_authorizations FROM PUBLIC;
DROP TRIGGER IF EXISTS chain_break_authorizations_no_mut ON audit.chain_break_authorizations;
DROP TRIGGER IF EXISTS chain_break_authorizations_no_trunc ON audit.chain_break_authorizations;
CREATE TRIGGER chain_break_authorizations_no_mut BEFORE UPDATE OR DELETE ON audit.chain_break_authorizations
  FOR EACH ROW EXECUTE FUNCTION audit.deny_mutation();
CREATE TRIGGER chain_break_authorizations_no_trunc BEFORE TRUNCATE ON audit.chain_break_authorizations
  FOR EACH STATEMENT EXECUTE FUNCTION audit.deny_mutation();
CREATE OR REPLACE FUNCTION audit.check_chain() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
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
  -- Reserved: an integrity.chain_break acknowledgment is accepted only from the collector's own
  -- chain and only for an authorization that root recorded in audit.chain_break_authorizations
  -- (no login role can write that table), and only once per server/seq.
  IF NEW.action = 'integrity.chain_break' THEN
    IF NEW.server_id <> 'collector' OR NEW.integrity <> 'chained' OR NEW.actor_id <> 'system:collector'
       OR NOT EXISTS (
         SELECT 1 FROM audit.chain_break_authorizations a
          WHERE a.auth_id::text = (c #>> '{details,auth_id}')
            AND a.server_id = (c #>> '{details,server_id}')
            AND a.server_seq::text = (c #>> '{details,seq}')
            AND encode(a.expected_prev_hash, 'hex') = (c #>> '{details,expected_prev_hash}')
            AND encode(a.actual_prev_hash, 'hex') = (c #>> '{details,actual_prev_hash}')
            AND encode(a.entry_hash, 'hex') = (c #>> '{details,entry_hash}'))
       OR EXISTS (
         SELECT 1 FROM audit.events b
          WHERE b.server_id = 'collector' AND b.action = 'integrity.chain_break'
            AND (b.canonical::jsonb #>> '{details,server_id}') = (c #>> '{details,server_id}')
            AND (b.canonical::jsonb #>> '{details,seq}') = (c #>> '{details,seq}')) THEN
      RAISE EXCEPTION 'unauthorized or duplicate chain_break acknowledgment at %', NEW.ingest_seq;
    END IF;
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
      -- An acknowledged break: allowed only when root recorded the authorization AND the
      -- collector's chain holds the matching acknowledgment for that same auth_id.
      IF NEW.server_id = 'collector' OR prev IS NULL OR NOT EXISTS (
           SELECT 1 FROM audit.chain_break_authorizations a
             JOIN audit.events b ON b.server_id = 'collector' AND b.integrity = 'chained'
                  AND b.action = 'integrity.chain_break' AND b.actor_id = 'system:collector'
                  AND (b.canonical::jsonb #>> '{details,auth_id}') = a.auth_id::text
            WHERE a.server_id = NEW.server_id AND a.server_seq = NEW.server_seq
              AND a.expected_prev_hash = prev AND a.actual_prev_hash = NEW.prev_hash
              AND a.entry_hash = NEW.entry_hash
              AND (b.canonical::jsonb #>> '{details,server_id}') = NEW.server_id
              AND (b.canonical::jsonb #>> '{details,seq}') = NEW.server_seq::text
              AND (b.canonical::jsonb #>> '{details,expected_prev_hash}') = encode(prev, 'hex')
              AND (b.canonical::jsonb #>> '{details,actual_prev_hash}') = encode(NEW.prev_hash, 'hex')
              AND (b.canonical::jsonb #>> '{details,entry_hash}') = encode(NEW.entry_hash, 'hex')) THEN
        RAISE EXCEPTION 'server chain mismatch % #%', NEW.server_id, NEW.server_seq;
      END IF;
    END IF;
  END IF;
  UPDATE audit.chain_head SET last_seq = NEW.ingest_seq, last_hash = NEW.central_hash;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION audit.check_chain() FROM PUBLIC;
COMMIT;
