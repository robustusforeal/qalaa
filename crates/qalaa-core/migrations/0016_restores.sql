-- One-click restore of a stored backup into the live database of an app.
--
-- One new table, nothing existing is rewritten or locked, so this is safe to apply while
-- the previous panel version still runs. To undo: `DROP TABLE restores`.
--
-- A restore is created already running, in one transaction with its safety backup (a row
-- in `backups` that is also running). Both unique "one active per target" indexes then
-- make a second restore, a scheduled backup or a manual backup of the same target wait
-- until this one has finished.

CREATE TABLE restores (
    id                UUID PRIMARY KEY,
    target_id         UUID NOT NULL REFERENCES backup_targets(id) ON DELETE CASCADE,
    -- The backup being restored, and the fresh backup of the current data taken first.
    backup_id         UUID REFERENCES backups(id) ON DELETE SET NULL,
    safety_backup_id  UUID REFERENCES backups(id) ON DELETE SET NULL,
    status            TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    requested_by      UUID NOT NULL,
    error_code        TEXT,
    error_detail      TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at       TIMESTAMPTZ
);
CREATE UNIQUE INDEX restores_one_active_per_target ON restores (target_id) WHERE status = 'running';
CREATE INDEX restores_target_created_idx ON restores (target_id, created_at DESC);
