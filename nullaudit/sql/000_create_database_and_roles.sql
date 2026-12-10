-- NullAudit: database and roles. DEPLOY STEP, run ONLY with John's OK, as the postgres superuser:
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -f 000_create_database_and_roles.sql
-- Passwords are NOT in this file. Set them afterwards with \password <role> and put each one
-- in its own root-owned 0600 file loaded by systemd LoadCredential= (never in chat or git).
-- Postgres keeps listening on 127.0.0.1 only; nothing here changes listen_addresses or pg_hba.

CREATE ROLE audit_owner  NOLOGIN;            -- owns schemas; migrations only
CREATE ROLE audit_ingest LOGIN;              -- collector: INSERT-only on evidence tables
CREATE ROLE audit_reader LOGIN;              -- read API (John and bots read through it): SELECT only
CREATE ROLE audit_viewer LOGIN;              -- manual tags / saved views only (viewer schema)
CREATE DATABASE nullaudit OWNER audit_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE nullaudit FROM PUBLIC;
GRANT CONNECT ON DATABASE nullaudit TO audit_ingest, audit_reader, audit_viewer;
