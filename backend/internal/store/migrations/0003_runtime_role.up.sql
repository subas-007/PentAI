-- Least privilege for the runtime role. Compose creates pentagi_app before the
-- first migration runs, so the grants below apply. Where the role does not exist
-- (tests, a bare database) the block does nothing.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pentagi_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, login_throttles TO pentagi_app;
        -- The audit trail is append-only for the runtime role: no UPDATE, no DELETE.
        GRANT SELECT, INSERT ON audit_events TO pentagi_app;
        GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO pentagi_app;
    END IF;
END $$;
