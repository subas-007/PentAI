-- The address count is a fixed window: it starts with the first counted attempt and
-- restarts once the window has passed. Before this, failures from one address added up
-- for as long as no lock reset them.
ALTER TABLE login_throttles ADD COLUMN window_started_at TIMESTAMPTZ NOT NULL DEFAULT now();
