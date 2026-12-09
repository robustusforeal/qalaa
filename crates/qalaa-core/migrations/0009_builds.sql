-- Phase 2a: built-in build, registry credentials, gated promote. Only new tables: nothing
-- existing is altered and no table has a trigger, so this is safe to apply while the
-- previous panel version is still running. The audit log is not touched.

-- A server marked here may run builds. Removing the server removes the mark.
CREATE TABLE builder_servers (
    server_id  UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE
);

-- Credentials for an external registry host. The password is sealed (AES-GCM, bound to
-- the row id) and is never returned to the UI. A row with no user is a registry that
-- needs no login, such as the plain registry:2 image.
CREATE TABLE registries (
    id            UUID PRIMARY KEY,
    host          TEXT NOT NULL UNIQUE
                  CHECK (host ~ '^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?$' AND length(host) <= 255),
    username      TEXT CHECK (username IS NULL OR length(username) BETWEEN 1 AND 256),
    password_enc  BYTEA,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((username IS NULL) = (password_enc IS NULL))
);

-- Build settings of an app. The webhook secret and the deploy key are sealed.
CREATE TABLE app_build_config (
    app_id              UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    repo_url            TEXT NOT NULL CHECK (length(repo_url) BETWEEN 1 AND 300),
    branch              TEXT NOT NULL CHECK (length(branch) BETWEEN 1 AND 200),
    builder_server_id   UUID REFERENCES servers(id) ON DELETE SET NULL,
    hook_secret_enc     BYTEA NOT NULL,
    deploy_key_enc      BYTEA,
    -- A JSON array of commands, each run inside the built image.
    checks              JSONB NOT NULL DEFAULT '[]'::jsonb,
    check_timeout_secs  INTEGER NOT NULL DEFAULT 600 CHECK (check_timeout_secs BETWEEN 10 AND 3600),
    migration_cmd       TEXT CHECK (migration_cmd IS NULL OR length(migration_cmd) <= 500),
    migration_db_image  TEXT NOT NULL DEFAULT 'postgres:16-alpine' CHECK (length(migration_db_image) <= 200),
    auto_deploy         BOOLEAN NOT NULL DEFAULT false,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE builds (
    id                UUID PRIMARY KEY,
    app_id            UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    commit_sha        TEXT NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    status            TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    source            TEXT NOT NULL CHECK (source IN ('webhook', 'manual')),
    -- The git host delivery id, or the request key of a manual build. A repeat with the
    -- same id for the same app is a replay and queues nothing.
    delivery_id       TEXT NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 128),
    requested_by      UUID,
    image_digest      TEXT CHECK (image_digest IS NULL OR image_digest ~ '^sha256:[0-9a-f]{64}$'),
    migration_result  TEXT CHECK (migration_result IN ('skipped', 'passed_empty', 'passed_restored', 'failed')),
    deploy_result     TEXT CHECK (deploy_result IN ('not_requested', 'started', 'failed')),
    error_code        TEXT,
    logs              TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ,
    UNIQUE (app_id, delivery_id)
);
-- One build at a time per app, enforced by the database and not only by the worker.
CREATE UNIQUE INDEX builds_one_running_per_app ON builds (app_id) WHERE status = 'running';
CREATE INDEX builds_queue_idx ON builds (created_at) WHERE status = 'queued';
CREATE INDEX builds_app_created_idx ON builds (app_id, created_at DESC);
