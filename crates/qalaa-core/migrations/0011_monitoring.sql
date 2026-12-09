-- Phase 2c: metrics, alert rules and history, the alert webhook, and the recorded
-- container terminal.
--
-- New tables, plus one nullable column on `sessions` (a metadata-only change in
-- Postgres), so this is safe to apply while the previous panel version still runs.
-- To undo: drop the seven new tables and `ALTER TABLE sessions DROP COLUMN reauth_at`.

-- When the session last proved its user again (password or second factor). The
-- container terminal and its recordings need this to be recent.
ALTER TABLE sessions ADD COLUMN reauth_at TIMESTAMPTZ;

-- One row per sample. `target` names what was measured ('server:<id>', 'server:<id>/disk:/',
-- 'container:<id>/<name>', 'app:<id>'). Raw rows are kept 48 hours, then rolled up.
CREATE TABLE metrics (
    target  TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 400),
    metric  TEXT NOT NULL CHECK (length(metric) BETWEEN 1 AND 64),
    at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    value   DOUBLE PRECISION NOT NULL
);
CREATE INDEX metrics_target_at_idx ON metrics (target, at DESC);
CREATE INDEX metrics_at_idx ON metrics (at);

-- Hourly averages and maxima of rolled-up rows, kept 30 days.
CREATE TABLE metrics_hourly (
    target     TEXT NOT NULL,
    metric     TEXT NOT NULL,
    hour       TIMESTAMPTZ NOT NULL,
    avg_value  DOUBLE PRECISION NOT NULL,
    max_value  DOUBLE PRECISION NOT NULL,
    samples    INTEGER NOT NULL CHECK (samples > 0),
    PRIMARY KEY (target, metric, hour)
);
CREATE INDEX metrics_hourly_hour_idx ON metrics_hourly (hour);

-- A rule watches one metric. Without a server or app it covers everything.
CREATE TABLE alert_rules (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    metric         TEXT NOT NULL CHECK (length(metric) BETWEEN 1 AND 64),
    op             TEXT NOT NULL CHECK (op IN ('gt', 'lt')),
    threshold      DOUBLE PRECISION NOT NULL,
    for_secs       INTEGER NOT NULL CHECK (for_secs BETWEEN 0 AND 86400),
    severity       TEXT NOT NULL CHECK (severity IN ('warning', 'critical')),
    cooldown_secs  INTEGER NOT NULL CHECK (cooldown_secs BETWEEN 0 AND 604800),
    server_id      UUID REFERENCES servers(id) ON DELETE CASCADE,
    app_id         UUID REFERENCES apps(id) ON DELETE CASCADE,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (server_id IS NULL OR app_id IS NULL)
);

INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs) VALUES
    ('disk_pct', 'gt', 85, 0, 'warning', 3600),
    ('mem_pct', 'gt', 90, 300, 'warning', 1800),
    ('cpu_pct', 'gt', 90, 600, 'warning', 1800),
    ('container_restarts_10m', 'gt', 3, 0, 'critical', 900),
    ('app_health_ok', 'lt', 1, 120, 'critical', 900),
    ('server_up', 'lt', 1, 180, 'critical', 900),
    ('tls_days_left', 'lt', 14, 0, 'warning', 86400);

-- Where each (rule, target) stands. Times are unix seconds.
CREATE TABLE alert_state (
    rule_id        UUID NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    target         TEXT NOT NULL,
    breach_since   BIGINT,
    firing         BOOLEAN NOT NULL DEFAULT false,
    last_fired_at  BIGINT,
    PRIMARY KEY (rule_id, target)
);

CREATE TABLE alert_history (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    event      TEXT NOT NULL CHECK (event IN ('firing', 'resolved')),
    rule_id    UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
    metric     TEXT NOT NULL,
    severity   TEXT NOT NULL,
    target     TEXT NOT NULL,
    label      TEXT NOT NULL,
    value      DOUBLE PRECISION,
    threshold  DOUBLE PRECISION NOT NULL,
    -- What happened to the notifications, for example 'email:ok webhook:failed'.
    delivery   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX alert_history_at_idx ON alert_history (at DESC);

-- The one webhook. The signing secret is sealed, bound to the row.
CREATE TABLE alert_webhook (
    singleton   BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    url         TEXT NOT NULL CHECK (url LIKE 'https://%' AND length(url) <= 500),
    secret_enc  BYTEA NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per terminal session. The recording is asciinema v2, sealed (AES-256-GCM,
-- bound to the session id), and rewritten every few seconds while the session runs.
CREATE TABLE terminal_sessions (
    id                   UUID PRIMARY KEY,
    user_id              UUID REFERENCES users(id) ON DELETE SET NULL,
    username             TEXT NOT NULL,
    server_id            UUID REFERENCES servers(id) ON DELETE SET NULL,
    server_name          TEXT NOT NULL,
    container            TEXT NOT NULL CHECK (container ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    ip                   TEXT NOT NULL,
    started_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at             TIMESTAMPTZ,
    end_reason           TEXT,
    bytes_in             BIGINT NOT NULL DEFAULT 0,
    bytes_out            BIGINT NOT NULL DEFAULT 0,
    recording_enc        BYTEA,
    recording_truncated  BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX terminal_sessions_started_idx ON terminal_sessions (started_at DESC);
