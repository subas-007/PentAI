ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
                  ADD COLUMN locked_until TIMESTAMPTZ;
DROP TABLE login_throttles;
