-- Outgoing webhooks: other systems react to panel events.
--
-- Two new tables, nothing existing is altered, so this is safe to apply while the previous
-- panel version still runs (it ignores them). The signing secret of each webhook is sealed
-- (AES-GCM, bound to the webhook id). A delivery keeps its payload so "send again" posts
-- exactly what was first sent, and keeps the same delivery id so a receiver can drop repeats.
-- To undo: DROP TABLE webhook_deliveries, outgoing_webhooks; and
-- DELETE FROM _sqlx_migrations WHERE version = 32.

CREATE TABLE outgoing_webhooks (
    id          UUID PRIMARY KEY,
    url         TEXT NOT NULL CHECK (url LIKE 'https://%' AND length(url) <= 500),
    secret_enc  BYTEA NOT NULL,
    events      TEXT[] NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 10),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE webhook_deliveries (
    id          UUID PRIMARY KEY,
    webhook_id  UUID NOT NULL REFERENCES outgoing_webhooks(id) ON DELETE CASCADE,
    event       TEXT NOT NULL CHECK (length(event) BETWEEN 1 AND 64),
    body        TEXT NOT NULL CHECK (length(body) <= 8192),
    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ok', 'failed')),
    attempts    INTEGER NOT NULL DEFAULT 0,
    -- The HTTP status of the last attempt, empty when no answer came.
    last_code   INTEGER,
    -- A short reason that never holds the address or anything the receiver sent back.
    last_error  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX webhook_deliveries_created_idx ON webhook_deliveries (created_at DESC);
CREATE INDEX webhook_deliveries_webhook_idx ON webhook_deliveries (webhook_id, created_at DESC);
