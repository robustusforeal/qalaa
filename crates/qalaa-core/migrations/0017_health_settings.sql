-- Per-app health check settings for deploys: on or off, which statuses count as healthy,
-- and how many seconds the new container gets. The path already lives in apps.health_path.
--
-- Three columns with constant defaults on an existing table: a metadata-only change in
-- Postgres, so this is safe to apply while the previous panel version still runs. The
-- defaults equal the behaviour before this change (checked, 2xx or 3xx, 60 seconds).
-- To undo: ALTER TABLE apps DROP COLUMN health_enabled, DROP COLUMN health_expect,
-- DROP COLUMN health_timeout_secs.

ALTER TABLE apps
    ADD COLUMN health_enabled      BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN health_expect       TEXT    NOT NULL DEFAULT '2xx3xx' CHECK (health_expect IN ('2xx', '2xx3xx')),
    ADD COLUMN health_timeout_secs INTEGER NOT NULL DEFAULT 60 CHECK (health_timeout_secs BETWEEN 5 AND 600);
