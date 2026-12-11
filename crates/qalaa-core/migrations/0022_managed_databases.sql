-- Managed databases (Postgres, MySQL, Redis in one click).
--
-- New table only: nothing existing is altered, so this is safe to apply while the
-- previous panel version is still running. A database is an `apps` row (its sealed env
-- holds the generated password, backups and the monitor already work on apps) plus one row
-- here that marks it as a database and tracks its creation.
-- To undo: DROP TABLE managed_databases; the apps rows of databases must be removed first
-- or they stay as ordinary apps.
CREATE TABLE managed_databases (
    app_id      UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    engine      TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'redis')),
    container   TEXT NOT NULL CHECK (container ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    status      TEXT NOT NULL DEFAULT 'creating' CHECK (status IN ('creating', 'running', 'failed')),
    error_code  TEXT,
    error       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
