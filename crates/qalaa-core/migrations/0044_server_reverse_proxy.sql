-- Which proxy serves a server's apps: the managed qalaa-proxy (the default), or a Caddy or
-- Traefik the operator already runs, fed with a generated file.
--
-- Two columns with constant defaults on an existing table: a metadata-only change in
-- Postgres, so it is safe while the previous panel version still runs (it ignores them and
-- keeps writing only routes.json, which is right for every existing server). The values are
-- checked here and again in the application; the entrypoint is written into a Traefik file,
-- so the pattern allows letters, digits, dash and underscore only.
-- To undo: ALTER TABLE servers DROP COLUMN reverse_proxy, DROP COLUMN proxy_entrypoint; and
-- DELETE FROM _sqlx_migrations WHERE version = 44.

ALTER TABLE servers
    ADD COLUMN reverse_proxy    TEXT NOT NULL DEFAULT 'qalaa'
        CHECK (reverse_proxy IN ('qalaa', 'caddy', 'traefik')),
    ADD COLUMN proxy_entrypoint TEXT NOT NULL DEFAULT 'websecure'
        CHECK (proxy_entrypoint ~ '^[A-Za-z0-9_-]{1,32}$');
