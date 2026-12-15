-- Automatic rollback after a deploy.
--
-- One new table, nothing existing is altered, so this is safe to apply while the previous
-- panel version still runs (it ignores it, and an app without a row has the feature off).
-- To undo: DROP TABLE auto_rollback; and DELETE FROM _sqlx_migrations WHERE version = 31.

CREATE TABLE auto_rollback (
    app_id       UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    enabled      BOOLEAN NOT NULL DEFAULT false,
    -- How long the new version is watched after the deploy.
    watch_secs   INTEGER NOT NULL DEFAULT 300 CHECK (watch_secs BETWEEN 120 AND 3600),
    -- The share of failed health probes (percent) at which the previous version comes back.
    fail_percent SMALLINT NOT NULL DEFAULT 50 CHECK (fail_percent BETWEEN 1 AND 100)
);
