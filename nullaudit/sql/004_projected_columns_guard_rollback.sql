-- Remove the 004 column guard. audit.check_chain() and all stored rows stay as they are.
BEGIN;
SET LOCAL ROLE audit_owner;
DROP TRIGGER IF EXISTS events_columns ON audit.events;
DROP FUNCTION IF EXISTS audit.check_columns();
COMMIT;
