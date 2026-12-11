-- Sign-in throttling moves off the account and onto (account, source address),
-- with a second scope that caps one address across all accounts. A lock on the
-- account alone let anyone who could reach the login disable the admin, and with
-- the admin went the halt control the spec requires.
CREATE TABLE login_throttles (
    scope        TEXT NOT NULL CHECK (scope IN ('account_ip', 'ip')),
    subject      TEXT NOT NULL CHECK (char_length(subject) <= 320),
    failed       INTEGER NOT NULL DEFAULT 0 CHECK (failed >= 0),
    locked_until TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope, subject)
);

ALTER TABLE users DROP COLUMN failed_logins, DROP COLUMN locked_until;
