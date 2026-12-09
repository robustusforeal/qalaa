-- Apps and their deployments. Only new tables: nothing existing is altered, so this is
-- safe to apply while the previous version of the panel is still running.
-- Docker env values live encrypted in env_enc (AES-256-GCM, bound to the app id).
CREATE TABLE apps (
    id                 UUID PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,39}$'),
    server_id          UUID NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    image_repo         TEXT NOT NULL CHECK (length(image_repo) BETWEEN 1 AND 255),
    pinned_digest      TEXT NOT NULL CHECK (pinned_digest ~ '^sha256:[0-9a-f]{64}$'),
    internal_port      INTEGER NOT NULL CHECK (internal_port BETWEEN 1 AND 65535),
    health_path        TEXT NOT NULL DEFAULT '/' CHECK (health_path LIKE '/%' AND length(health_path) <= 200),
    env_enc            BYTEA NOT NULL,
    -- The container serving traffic now. Set only after a deploy passed its health check.
    current_container  TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX apps_server_id_idx ON apps (server_id);

CREATE TABLE deployments (
    id               UUID PRIMARY KEY,
    app_id           UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    digest           TEXT NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    status           TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    -- A repeated submit with the same key returns this row instead of deploying again.
    idempotency_key  TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
    requested_by     UUID,
    container        TEXT,
    error_code       TEXT,
    error            TEXT,
    logs             TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    UNIQUE (app_id, idempotency_key)
);
-- One deploy at a time per app, enforced by the database and not only by the code.
CREATE UNIQUE INDEX deployments_one_active_per_app
    ON deployments (app_id) WHERE status IN ('pending', 'running');
CREATE INDEX deployments_app_created_idx ON deployments (app_id, created_at DESC);
