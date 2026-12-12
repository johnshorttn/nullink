-- Nullink job queue: database and least-privilege roles. Run as the postgres superuser:
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -f 000_create_database_and_roles.sql
--   then schema_pg.sql inside nullink_jobq as jobq_owner, then 001_grants.sql (see docs/JOBQ.md)
-- No passwords: the service connects over the local socket with peer auth as OS user nullink-jobq.
-- Postgres keeps listening on 127.0.0.1 only; nothing here changes listen_addresses or pg_hba.
CREATE ROLE jobq_owner NOLOGIN;              -- owns schema and objects; migrations only
CREATE ROLE jobq_reader NOLOGIN;             -- progress views only
CREATE ROLE "nullink-jobq" LOGIN;            -- the service: DML without DELETE/TRUNCATE; audit INSERT-only
GRANT jobq_reader TO "nullink-jobq";
CREATE DATABASE nullink_jobq OWNER jobq_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE nullink_jobq FROM PUBLIC;
GRANT CONNECT ON DATABASE nullink_jobq TO "nullink-jobq";
