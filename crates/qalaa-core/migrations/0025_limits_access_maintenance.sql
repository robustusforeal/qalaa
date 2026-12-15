-- Per-app CPU and memory limits, maintenance mode, and per-domain basic auth and IP
-- allowlist.
--
-- Only columns with constant defaults on existing tables, plus one alert rule: a
-- metadata-only change in Postgres, so it is safe to apply while the previous panel
-- version still runs. The defaults equal the behaviour before this change (no limit, not
-- in maintenance, domain open to everyone).
-- To undo: remove the added columns from apps and domains and the alert rule whose
-- metric is 'container_oom'.

ALTER TABLE apps
    -- `docker run --memory` value such as 512m, empty = no limit. Validated by the panel.
    ADD COLUMN memory_limit        TEXT    NOT NULL DEFAULT '' CHECK (length(memory_limit) <= 16),
    -- `docker run --cpus` value such as 0.5, empty = no limit.
    ADD COLUMN cpu_limit           TEXT    NOT NULL DEFAULT '' CHECK (length(cpu_limit) <= 12),
    ADD COLUMN maintenance         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN maintenance_message TEXT    NOT NULL DEFAULT '' CHECK (length(maintenance_message) <= 4000),
    -- One address or CIDR range per line: clients that still reach the app in maintenance.
    ADD COLUMN maintenance_allow   TEXT    NOT NULL DEFAULT '' CHECK (length(maintenance_allow) <= 8000);

ALTER TABLE domains
    ADD COLUMN basic_auth_user TEXT,
    -- Argon2id hash only, never the password.
    ADD COLUMN basic_auth_hash TEXT,
    -- One address or CIDR range per line. Empty = open to everyone.
    ADD COLUMN ip_allow        TEXT NOT NULL DEFAULT '' CHECK (length(ip_allow) <= 8000),
    ADD CONSTRAINT domains_basic_auth_pair
        CHECK ((basic_auth_user IS NULL) = (basic_auth_hash IS NULL));

-- Fires when Docker reports the container was killed for running out of memory.
INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs)
VALUES ('container_oom', 'gt', 0, 0, 'critical', 900);
