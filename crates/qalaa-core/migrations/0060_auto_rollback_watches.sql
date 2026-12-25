-- The automatic rollback watches in progress, so a panel restart or update does not drop
-- the protection of a release that just went out. A row lives only as long as its watch.
-- To undo: DROP TABLE auto_rollback_watches;
CREATE TABLE auto_rollback_watches (
    app_id        uuid        PRIMARY KEY REFERENCES apps (id) ON DELETE CASCADE,
    deployment_id uuid        NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    container     text        NOT NULL,
    digest        text        NOT NULL,
    watch_secs    integer     NOT NULL CHECK (watch_secs > 0),
    fail_percent  smallint    NOT NULL CHECK (fail_percent BETWEEN 1 AND 100),
    started_at    timestamptz NOT NULL DEFAULT now()
);
