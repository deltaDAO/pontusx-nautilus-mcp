-- Database roles. Passwords are set by the operator (ALTER ROLE ... PASSWORD), never here.
--   nautilus_app   : the gateway's normal connection (jobs, secret metadata, shares)
--   audit_writer   : appends audit events; may read only (seq, hash) to extend the chain
--   audit_reader   : reads the audit trail (audit_query, audit verify, SIEM export)
-- No role but the migration owner may UPDATE or DELETE audit_events.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nautilus_app') THEN CREATE ROLE nautilus_app LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'audit_writer') THEN CREATE ROLE audit_writer LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'audit_reader') THEN CREATE ROLE audit_reader LOGIN; END IF;
END
$$;
--> statement-breakpoint
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public TO nautilus_app, audit_writer, audit_reader;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON jobs, secret_refs, shares TO nautilus_app;
--> statement-breakpoint
GRANT INSERT ON audit_events TO audit_writer;
--> statement-breakpoint
GRANT SELECT (seq, hash) ON audit_events TO audit_writer;
--> statement-breakpoint
GRANT SELECT ON audit_events TO audit_reader;
--> statement-breakpoint
-- Defence in depth: even a role that is later granted UPDATE/DELETE by mistake cannot
-- change history.
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END
$$ LANGUAGE plpgsql;
--> statement-breakpoint
DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
--> statement-breakpoint
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable();
