-- Drop the window. The address counts fall back to cumulative counting, as in migration 0002.
ALTER TABLE login_throttles DROP COLUMN window_started_at;
