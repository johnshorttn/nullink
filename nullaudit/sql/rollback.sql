-- NullAudit rollback. DESTRUCTIVE: removes the audit database. Run ONLY with John's explicit OK,
-- and only after taking a pg_dump (see docs/NULLAUDIT.md "Rollback"). Production logs elsewhere
-- (Nullink JSONL files, journald, etc.) are never touched by NullAudit and are not affected.
--   sudo -u postgres pg_dump -Fc nullaudit > /root/nullaudit-$(date +%F).dump
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -f rollback.sql
DROP DATABASE IF EXISTS nullaudit;
DROP ROLE IF EXISTS audit_viewer;
DROP ROLE IF EXISTS audit_reader;
DROP ROLE IF EXISTS audit_ingest;
DROP ROLE IF EXISTS audit_owner;
