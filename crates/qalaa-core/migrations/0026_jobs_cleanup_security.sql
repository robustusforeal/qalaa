-- Scheduled jobs per app, Docker disk cleanup per server, and the server security checks.
--
-- New tables only, plus three alert rules, so this is safe to apply while the previous
-- panel version still runs. Nothing existing is altered.
-- To undo, in this order: stop the new panel, drop the six new tables, delete the alert
-- rules whose metric is 'job_ok' or 'security_ok', and DELETE FROM _sqlx_migrations WHERE
-- version = 26 (otherwise the previous panel, whose migration list ends at 25, refuses to
-- start, and the new one would skip this file and query tables that are gone). The disk
-- alert is the existing 'disk_pct' rule.

-- One command per row, run inside the app's current container on a cron schedule.
CREATE TABLE app_jobs (
    id           UUID PRIMARY KEY,
    app_id       UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name         TEXT NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$'),
    -- Five fields; the panel parses it again before every use.
    cron         TEXT NOT NULL CHECK (length(cron) BETWEEN 9 AND 100),
    -- 'UTC' or a fixed offset such as '+03:30'.
    timezone     TEXT NOT NULL DEFAULT 'UTC' CHECK (timezone ~ '^(UTC|[+-][0-9]{2}:[0-9]{2})$'),
    command      TEXT NOT NULL CHECK (length(command) BETWEEN 1 AND 4000),
    enabled      BOOLEAN NOT NULL DEFAULT true,
    next_run_at  TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (app_id, name)
);
CREATE INDEX app_jobs_due_idx ON app_jobs (next_run_at) WHERE enabled;

CREATE TABLE app_job_runs (
    id            UUID PRIMARY KEY,
    job_id        UUID NOT NULL REFERENCES app_jobs(id) ON DELETE CASCADE,
    status        TEXT NOT NULL CHECK (status IN ('due', 'running', 'succeeded', 'failed')),
    trigger       TEXT NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by  UUID,
    exit_code     INTEGER,
    -- The last 64 KiB of stdout and stderr together.
    output        TEXT NOT NULL DEFAULT '' CHECK (length(output) <= 70000),
    error_code    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);
-- A job never has two runs waiting or running, whoever asks (schedule or button).
CREATE UNIQUE INDEX app_job_runs_one_active_per_job ON app_job_runs (job_id) WHERE status IN ('due', 'running');
CREATE INDEX app_job_runs_job_created_idx ON app_job_runs (job_id, created_at DESC);
CREATE INDEX app_job_runs_queue_idx ON app_job_runs (created_at) WHERE status = 'due';

-- Per server: how often the Docker cleanup runs. No row means off.
CREATE TABLE cleanup_settings (
    server_id    UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    schedule     TEXT NOT NULL CHECK (schedule IN ('daily', 'weekly')),
    at_hour      SMALLINT NOT NULL DEFAULT 3 CHECK (at_hour BETWEEN 0 AND 23),
    next_run_at  TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE cleanup_runs (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id           UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    trigger             TEXT NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by        UUID,
    status              TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    freed_bytes         BIGINT CHECK (freed_bytes IS NULL OR freed_bytes >= 0),
    images_removed      INTEGER,
    containers_removed  INTEGER,
    cache_pruned        BOOLEAN,
    error_code          TEXT,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at         TIMESTAMPTZ
);
-- One cleanup at a time per server.
CREATE UNIQUE INDEX cleanup_runs_one_running_per_server ON cleanup_runs (server_id) WHERE status = 'running';
CREATE INDEX cleanup_runs_server_started_idx ON cleanup_runs (server_id, started_at DESC);

-- The latest result of every check on every server. Read-only checks, never a change.
CREATE TABLE security_checks (
    server_id   UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    check_id    TEXT NOT NULL CHECK (check_id ~ '^[a-z_]{1,32}$'),
    status      TEXT NOT NULL CHECK (status IN ('pass', 'warn', 'unknown')),
    detail      TEXT NOT NULL DEFAULT '' CHECK (length(detail) <= 600),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, check_id)
);

-- Alerts go through the existing rules and channels: a failed job run, and a security
-- check that turned from pass to warn. Disk space uses the existing 'disk_pct' rule.
INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs) VALUES
    ('job_ok', 'lt', 1, 0, 'warning', 600),
    ('security_ok', 'lt', 1, 0, 'warning', 3600);
