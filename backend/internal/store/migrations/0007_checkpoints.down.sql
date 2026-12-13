ALTER TABLE subtasks
    DROP COLUMN IF EXISTS result,
    DROP COLUMN IF EXISTS checkpoint;

ALTER TABLE flows
    DROP COLUMN IF EXISTS checkpoint;
