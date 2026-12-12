-- Narrow the runtime role to what the server uses. The server never deletes users,
-- never reads the audit trail, and must not choose the audit row's id or timestamp.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pentagi_app') THEN
        REVOKE DELETE ON users FROM pentagi_app;
        REVOKE SELECT, INSERT ON audit_events FROM pentagi_app;
        GRANT INSERT (actor, action, outcome, source_ip) ON audit_events TO pentagi_app;
        -- A column INSERT needs only USAGE on the id sequence, which nextval uses.
        REVOKE SELECT ON SEQUENCE audit_events_id_seq FROM pentagi_app;
    END IF;
END $$;
