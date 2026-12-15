-- Recover a lost server's apps on another server.
--
-- Two new tables, nothing existing is rewritten, so this is safe to apply while the previous
-- panel version still runs (it ignores them). A recovery is one run; its steps are the
-- checklist the owner confirmed, one row per app and step. The ids of servers, apps,
-- targets and backups are plain columns with no foreign key on purpose: the lost server is
-- usually removed afterwards, and the record of what was recovered must outlive it.
-- To undo: DROP TABLE recovery_steps; DROP TABLE recoveries; and DELETE FROM _sqlx_migrations
-- WHERE version = 28. Apps that were already moved stay on their new server.

CREATE TABLE recoveries (
    id               UUID PRIMARY KEY,
    from_server_id   UUID NOT NULL,
    from_server_name TEXT NOT NULL,
    to_server_id     UUID NOT NULL,
    to_server_name   TEXT NOT NULL,
    -- The recovery point: each backup was taken at or before it.
    point            TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('running', 'finished')),
    requested_by     UUID NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at      TIMESTAMPTZ
);
-- One recovery at a time: two would deploy to the same servers at once.
CREATE UNIQUE INDEX recoveries_one_running ON recoveries ((true)) WHERE status = 'running';
CREATE INDEX recoveries_from_idx ON recoveries (from_server_id, created_at DESC);

CREATE TABLE recovery_steps (
    id           BIGSERIAL PRIMARY KEY,
    recovery_id  UUID NOT NULL REFERENCES recoveries(id) ON DELETE CASCADE,
    -- The order the steps run in.
    ord          INTEGER NOT NULL,
    app_id       UUID NOT NULL,
    app_name     TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('move', 'deploy', 'restore', 'health', 'domains')),
    target_id    UUID,
    backup_id    UUID,
    label        TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL CHECK (status IN ('pending', 'running', 'ok', 'failed', 'skipped')),
    error_code   TEXT,
    -- For the log and the owner's support request, never shown on a page.
    error_detail TEXT,
    -- The container the deploy step started, for the steps after it.
    note         TEXT,
    finished_at  TIMESTAMPTZ,
    UNIQUE (recovery_id, ord)
);
