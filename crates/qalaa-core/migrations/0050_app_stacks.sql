-- Stacks: a group of services deployed from one compose file (docker compose on the server).
--
-- Two new tables, nothing existing is altered, so this is safe to apply while the previous
-- panel version still runs (it never reads them). A stack is an `apps` row (its sealed env
-- holds the stack's secrets, its domains hang on it) plus one `app_stacks` row that marks
-- it as a stack and keeps the checked compose file and the state of the last run.
-- `stack_routes` says which service and port a domain of the stack goes to.
-- To undo: DROP TABLE stack_routes; DROP TABLE app_stacks; the apps rows of stacks must be
-- removed first or they stay as ordinary apps; and DELETE FROM _sqlx_migrations WHERE version = 50.

CREATE TABLE app_stacks (
    app_id      UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    -- The file as the panel re-wrote it after checking it, never the text that was pasted.
    compose     TEXT NOT NULL CHECK (length(compose) BETWEEN 1 AND 131072),
    status      TEXT NOT NULL DEFAULT 'created'
                CHECK (status IN ('created', 'deploying', 'running', 'stopped', 'failed')),
    error_code  TEXT,
    error       TEXT,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE stack_routes (
    domain_id  UUID PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    app_id     UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    service    TEXT NOT NULL CHECK (service ~ '^[a-z][a-z0-9-]{0,29}$'),
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535)
);
CREATE INDEX stack_routes_app_id_idx ON stack_routes (app_id);
