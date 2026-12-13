-- Where a run is, so it can resume after a pause (spec §8). A checkpoint is the agent's state
-- as JSON: the conversation so far, the calls used, and any call waiting for a person.
-- Changes ship as new numbered pairs. Never edit a migration that has run anywhere.

ALTER TABLE flows
    ADD COLUMN checkpoint JSONB;

ALTER TABLE subtasks
    ADD COLUMN checkpoint JSONB,
    ADD COLUMN result     TEXT CHECK (result IS NULL OR char_length(result) <= 8000);
