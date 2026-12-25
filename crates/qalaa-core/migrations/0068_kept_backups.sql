-- Records of finished backups that outlive their app, stack or database (issue #324).
--
-- One new table, nothing existing is rewritten or locked. To undo: `DROP TABLE kept_backups`.
--
-- Deleting an app cascades its targets and their backups. Unless the operator asks to drop
-- the records, the finished ones are copied here first, so they stay listed and downloadable.
-- No foreign keys: the rows they came from are gone.

CREATE TABLE kept_backups (
    id           UUID PRIMARY KEY, -- the backup's id, which its encryption context names
    app_name     TEXT NOT NULL,
    target_name  TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('postgres', 'mysql', 'volume')),
    object_key   TEXT NOT NULL,
    size_bytes   BIGINT NOT NULL,
    sha256       TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL
);
