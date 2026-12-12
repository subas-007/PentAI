-- Restore the grants from migration 0003.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pentagi_app') THEN
        REVOKE INSERT (actor, action, outcome, source_ip) ON audit_events FROM pentagi_app;
        GRANT SELECT, INSERT ON audit_events TO pentagi_app;
        GRANT DELETE ON users TO pentagi_app;
        GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO pentagi_app;
    END IF;
END $$;
