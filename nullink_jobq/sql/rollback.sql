-- Full removal (only with John's OK; the audit trail goes with it, so dump first):
--   sudo -u postgres pg_dump -Fc nullink_jobq > /opt/nullink-deployment-backups/<dir>/nullink_jobq-final.dump
DROP DATABASE IF EXISTS nullink_jobq;
DROP ROLE IF EXISTS "nullink-jobq";
DROP ROLE IF EXISTS jobq_reader;
DROP ROLE IF EXISTS jobq_owner;
