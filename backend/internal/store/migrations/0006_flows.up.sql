-- Flows, their subtasks, their event stream and their approvals (spec §8, §13).
-- Changes ship as new numbered pairs. Never edit a migration that has run anywhere.

CREATE TABLE flows (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id               UUID NOT NULL REFERENCES users (id),
    objective              TEXT NOT NULL CHECK (char_length(objective) BETWEEN 1 AND 4000),
    -- The authorized targets: a JSON array of scope entries, checked by the scope package.
    scope                  JSONB NOT NULL CHECK (jsonb_typeof(scope) = 'array'),
    rules_of_engagement    TEXT NOT NULL CHECK (char_length(rules_of_engagement) BETWEEN 1 AND 8000),
    engagement_starts_at   TIMESTAMPTZ NOT NULL,
    engagement_ends_at     TIMESTAMPTZ NOT NULL,
    acknowledged_by        UUID NOT NULL REFERENCES users (id),
    acknowledged_at        TIMESTAMPTZ NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('created', 'running', 'waiting', 'finished', 'failed', 'stopped')),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (engagement_ends_at > engagement_starts_at)
);

CREATE INDEX flows_owner_idx ON flows (owner_id, created_at DESC);

CREATE TABLE subtasks (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    flow_id    UUID NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    position   INTEGER NOT NULL CHECK (position >= 0),
    goal       TEXT NOT NULL CHECK (char_length(goal) BETWEEN 1 AND 2000),
    role       TEXT NOT NULL CHECK (role IN ('primary', 'pentester')),
    status     TEXT NOT NULL CHECK (status IN ('created', 'running', 'waiting', 'finished', 'failed', 'stopped')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (flow_id, position)
);

-- The event stream. Ids only grow, so a client resumes from the last id it saw.
CREATE TABLE flow_events (
    id          BIGSERIAL PRIMARY KEY,
    flow_id     UUID NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    subtask_id  UUID REFERENCES subtasks (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 64),
    payload     JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX flow_events_flow_idx ON flow_events (flow_id, id);

-- A tool call that needs a person's decision. It is pending until someone decides it.
CREATE TABLE approvals (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    flow_id     UUID NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    subtask_id  UUID REFERENCES subtasks (id) ON DELETE CASCADE,
    tool        TEXT NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 64),
    command     TEXT NOT NULL CHECK (char_length(command) <= 8000),
    tier        SMALLINT NOT NULL CHECK (tier BETWEEN 0 AND 3),
    status      TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied')),
    decided_by  UUID REFERENCES users (id),
    decided_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((status = 'pending') = (decided_at IS NULL))
);

CREATE INDEX approvals_flow_pending_idx ON approvals (flow_id) WHERE status = 'pending';

-- Least privilege for the runtime role, as in 0003. The event stream is append-only for it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pentagi_app') THEN
        GRANT SELECT, INSERT, UPDATE ON flows, subtasks, approvals TO pentagi_app;
        GRANT SELECT, INSERT ON flow_events TO pentagi_app;
        GRANT USAGE, SELECT ON SEQUENCE flow_events_id_seq TO pentagi_app;
    END IF;
END $$;
