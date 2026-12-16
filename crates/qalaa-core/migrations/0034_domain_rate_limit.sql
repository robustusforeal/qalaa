-- Per-domain rate limit (a token bucket per client address) and a block list.
--
-- Only nullable columns and one column with a constant default on an existing table: a
-- metadata-only change in Postgres, so it is safe while the previous panel version still
-- runs (it ignores the columns). NULL rate means "no limit" and an empty block list means
-- "nobody is blocked", which is the behaviour of every existing domain.
-- To undo: ALTER TABLE domains DROP COLUMN rate_rps, DROP COLUMN rate_burst,
-- DROP COLUMN ip_block; and DELETE FROM _sqlx_migrations WHERE version = 34.

ALTER TABLE domains
    -- Requests per second per client address, and the bucket size. Both set or both NULL.
    ADD COLUMN rate_rps   INTEGER CHECK (rate_rps BETWEEN 1 AND 10000),
    ADD COLUMN rate_burst INTEGER CHECK (rate_burst BETWEEN 1 AND 100000),
    -- One address or CIDR range per line, answered 403. Empty = nobody is blocked.
    ADD COLUMN ip_block   TEXT NOT NULL DEFAULT '' CHECK (length(ip_block) <= 8000),
    ADD CONSTRAINT domains_rate_pair CHECK ((rate_rps IS NULL) = (rate_burst IS NULL));
