-- Phase 1 schema. Changes ship as new numbered pairs. Never edit a migration
-- that has run anywhere.

CREATE TABLE users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username             TEXT NOT NULL CHECK (char_length(username) BETWEEN 3 AND 64),
    password_hash        TEXT NOT NULL,
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
    failed_logins        INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until         TIMESTAMPTZ,
    session_version      INTEGER NOT NULL DEFAULT 1,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- "Admin" and "admin" cannot both exist.
CREATE UNIQUE INDEX users_username_lower_key ON users (lower(username));

-- Layout required by github.com/alexedwards/scs/pgxstore.
CREATE TABLE sessions (
    token  TEXT PRIMARY KEY,
    data   BYTEA NOT NULL,
    expiry TIMESTAMPTZ NOT NULL
);

CREATE INDEX sessions_expiry_idx ON sessions (expiry);

-- Security events. actor holds the username that was tried, so it is capped.
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor       TEXT NOT NULL CHECK (char_length(actor) <= 256),
    action      TEXT NOT NULL CHECK (char_length(action) <= 64),
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
    source_ip   INET
);
