-- DNS records at a provider (Cloudflare): the sealed API token, and which records the panel
-- created itself, so only those are ever offered for deletion.
--
-- New tables only, so the previous panel version keeps running and ignores them.
-- To undo: DROP TABLE dns_records, dns_provider; and
-- DELETE FROM _sqlx_migrations WHERE version = 52.

CREATE TABLE dns_provider (
    singleton  BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    -- AES-256-GCM sealed by the panel's secret key. The page never shows it back.
    token_enc  BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per domain whose record the panel created, with the value it wrote.
CREATE TABLE dns_records (
    domain_id   UUID PRIMARY KEY REFERENCES domains (id) ON DELETE CASCADE,
    zone_id     TEXT NOT NULL CHECK (length(zone_id) BETWEEN 1 AND 64),
    record_id   TEXT NOT NULL CHECK (length(record_id) BETWEEN 1 AND 64),
    record_type TEXT NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME')),
    content     TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 253),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
