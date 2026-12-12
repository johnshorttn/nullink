-- Restore the 001 audit.check_chain() (no acknowledged breaks).
BEGIN;
SET LOCAL ROLE audit_owner;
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
REVOKE ALL ON FUNCTION audit.check_chain() FROM PUBLIC;
COMMIT;
