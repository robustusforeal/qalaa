-- Named volumes an app mounts (stateful apps such as a CMS with uploads).
--
-- New table only: nothing existing is altered, so this is safe to apply while the previous
-- panel version is still running (it never reads the table). The Docker volume name is
-- the primary key, so two apps can never claim the same volume, even when their names
-- would build the same string. Rows go away with the app; the data on the server stays
-- unless the operator ticks "delete the data" when deleting the app.
-- To undo: DROP TABLE app_volumes; and DELETE FROM _sqlx_migrations WHERE version = 43.
CREATE TABLE app_volumes (
    volume      TEXT PRIMARY KEY CHECK (volume ~ '^qalaa-[a-z0-9-]{1,121}$'),
    app_id      UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,29}$'),
    mount_path  TEXT NOT NULL CHECK (mount_path ~ '^/[A-Za-z0-9._/-]{1,199}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (app_id, name),
    UNIQUE (app_id, mount_path)
);
