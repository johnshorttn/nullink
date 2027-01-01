-- NullAudit 004: refuse a row whose displayed columns differ from its signed canonical text.
-- Why: audit.check_chain() compares only event_id, action and actor_id (plus the chain fields), so a
-- compromised ingest role could insert a valid entry with a forged summary, details, result, ...
-- This is a second BEFORE INSERT trigger next to audit.check_chain(); that function is unchanged.
-- The projection mirrors project() in nullaudit/collector/store.py: change both together.
-- clock_skew_ms is measured by the collector and has no signed copy, so it is not compared.
-- Apply: sudo -u postgres psql -d nullaudit -v ON_ERROR_STOP=1 -f 004_projected_columns_guard.sql
-- Roll back with 004_projected_columns_guard_rollback.sql. No grants or stored rows change.
BEGIN;
SET LOCAL ROLE audit_owner;
CREATE OR REPLACE FUNCTION audit.check_columns() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, audit AS $$
DECLARE
  c jsonb := NEW.canonical::jsonb;
  m jsonb := NEW.central_meta::jsonb;
  imported boolean := coalesce(c->>'integrity', '') = 'imported';
  bad text[];
BEGIN
  bad := array_remove(ARRAY[
    CASE WHEN NEW.server_id       IS DISTINCT FROM c->>'server_id'       THEN 'server_id' END,
    CASE WHEN NEW.stream IS DISTINCT FROM coalesce(nullif(c->>'stream', ''), nullif(c #>> '{source,name}', ''),
                                                   split_part(c->>'action', '.', 1)) THEN 'stream' END,
    CASE WHEN NEW.integrity IS DISTINCT FROM (CASE WHEN imported THEN 'imported' ELSE 'chained' END) THEN 'integrity' END,
    CASE WHEN NEW.ts_utc          IS DISTINCT FROM (c->>'ts_utc')::timestamptz      THEN 'ts_utc' END,
    CASE WHEN NEW.ts_received     IS DISTINCT FROM (m->>'ts_received')::timestamptz THEN 'ts_received' END,
    CASE WHEN NEW.actor_id        IS DISTINCT FROM c->>'actor_id'        THEN 'actor_id' END,
    CASE WHEN NEW.actor_kind      IS DISTINCT FROM c->>'actor_kind'      THEN 'actor_kind' END,
    CASE WHEN NEW.actor_role      IS DISTINCT FROM c->>'actor_role'      THEN 'actor_role' END,
    CASE WHEN NEW.identity_source IS DISTINCT FROM c->>'identity_source' THEN 'identity_source' END,
    CASE WHEN NEW.identity_ref    IS DISTINCT FROM c->>'identity_ref'    THEN 'identity_ref' END,
    CASE WHEN NEW.on_behalf_of    IS DISTINCT FROM c->>'on_behalf_of'    THEN 'on_behalf_of' END,
    CASE WHEN NEW.action          IS DISTINCT FROM c->>'action'          THEN 'action' END,
    CASE WHEN NEW.category        IS DISTINCT FROM c->>'category'        THEN 'category' END,
    CASE WHEN NEW.target_type     IS DISTINCT FROM c->>'target_type'     THEN 'target_type' END,
    CASE WHEN NEW.target          IS DISTINCT FROM c->>'target'          THEN 'target' END,
    CASE WHEN NEW.project         IS DISTINCT FROM c->>'project'         THEN 'project' END,
    CASE WHEN NEW.job_id          IS DISTINCT FROM c->>'job_id'          THEN 'job_id' END,
    CASE WHEN NEW.session_id      IS DISTINCT FROM c->>'session_id'      THEN 'session_id' END,
    CASE WHEN NEW.src_ip          IS DISTINCT FROM c->>'src_ip'          THEN 'src_ip' END,
    CASE WHEN NEW.reason          IS DISTINCT FROM c->>'reason'          THEN 'reason' END,
    CASE WHEN NEW.result          IS DISTINCT FROM c->>'result'          THEN 'result' END,
    CASE WHEN NEW.destructive     IS DISTINCT FROM coalesce((c->>'destructive')::boolean, false) THEN 'destructive' END,
    CASE WHEN NEW.approval_state  IS DISTINCT FROM c->>'approval_state'  THEN 'approval_state' END,
    CASE WHEN NEW.approval_ref    IS DISTINCT FROM (c->>'approval_ref')::uuid THEN 'approval_ref' END,
    CASE WHEN NEW.caused_by       IS DISTINCT FROM (c->>'caused_by')::uuid    THEN 'caused_by' END,
    CASE WHEN NEW.summary         IS DISTINCT FROM c->>'summary'         THEN 'summary' END,
    CASE WHEN NEW.details   IS DISTINCT FROM coalesce(nullif(c->'details', 'null'::jsonb), '{}'::jsonb) THEN 'details' END,
    CASE WHEN NEW.redaction IS DISTINCT FROM nullif(c->'redaction', 'null'::jsonb) THEN 'redaction' END,
    CASE WHEN NEW.host      IS DISTINCT FROM coalesce(nullif(c->'host', 'null'::jsonb), '{}'::jsonb) THEN 'host' END,
    CASE WHEN NEW.source    IS DISTINCT FROM nullif(c->'source', 'null'::jsonb) THEN 'source' END,
    CASE WHEN NEW.pii             IS DISTINCT FROM coalesce((c->>'pii')::boolean, false) THEN 'pii' END,
    CASE WHEN NEW.canon_version   IS DISTINCT FROM coalesce((c->>'v')::integer, 1) THEN 'canon_version' END,
    CASE WHEN NEW.legacy_source_id IS DISTINCT FROM (CASE WHEN imported THEN c #>> '{legacy,source}' END)
         THEN 'legacy_source_id' END,
    CASE WHEN NEW.legacy_locator   IS DISTINCT FROM (CASE WHEN imported THEN c #>> '{legacy,locator}' END)
         THEN 'legacy_locator' END,
    CASE WHEN encode(NEW.legacy_line_sha256, 'hex')
              IS DISTINCT FROM (CASE WHEN imported THEN c #>> '{legacy,line_sha256}' END)
         THEN 'legacy_line_sha256' END
  ]::text[], NULL);
  IF cardinality(bad) > 0 THEN
    RAISE EXCEPTION 'displayed columns differ from canonical text at %: %', NEW.ingest_seq, array_to_string(bad, ', ');
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION audit.check_columns() FROM PUBLIC;
DROP TRIGGER IF EXISTS events_columns ON audit.events;
CREATE TRIGGER events_columns BEFORE INSERT ON audit.events FOR EACH ROW EXECUTE FUNCTION audit.check_columns();
COMMIT;
