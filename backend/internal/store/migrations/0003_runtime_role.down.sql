DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pentagi_app') THEN
        REVOKE ALL ON users, sessions, login_throttles, audit_events FROM pentagi_app;
        REVOKE ALL ON SEQUENCE audit_events_id_seq FROM pentagi_app;
    END IF;
END $$;
