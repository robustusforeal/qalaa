-- Domains and the versioned proxy config per server. Only new tables: nothing existing
-- is altered, so this is safe to apply while the previous panel version still runs.
-- Rollback: DROP TABLE proxy_configs; DROP TABLE domains; (no other table refers to them).
CREATE TABLE domains (
    id           UUID PRIMARY KEY,
    app_id       UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    -- Stored lowercase. One hostname belongs to one app, ever.
    hostname     TEXT NOT NULL UNIQUE
                 CHECK (length(hostname) BETWEEN 3 AND 253 AND hostname = lower(hostname)),
    -- True once DNS was seen pointing at the app's server. Only verified domains are routed.
    verified     BOOLEAN NOT NULL DEFAULT false,
    verified_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX domains_app_id_idx ON domains (app_id);

CREATE TABLE proxy_configs (
    server_id   UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    version     BIGINT NOT NULL CHECK (version >= 1),
    json        TEXT NOT NULL,
    sha256      TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Set only after the file on the server was read back and matched sha256.
    applied_at  TIMESTAMPTZ,
    PRIMARY KEY (server_id, version)
);
