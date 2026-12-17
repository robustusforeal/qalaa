-- Per-domain HSTS max age and a redirect to another domain of the same app.
--
-- Only nullable columns on an existing table: a metadata-only change in Postgres, so it is
-- safe while the previous panel version still runs (it ignores the columns). NULL means "no
-- HSTS header" and "no redirect", the behaviour of every existing domain. The same-app and
-- no-loop rules are checked in the application under the app row lock; the foreign key only
-- clears the redirect when its target domain is removed.
-- To undo: ALTER TABLE domains DROP COLUMN hsts_max_age, DROP COLUMN redirect_to; and
-- DELETE FROM _sqlx_migrations WHERE version = 39.

ALTER TABLE domains
    ADD COLUMN hsts_max_age INTEGER CHECK (hsts_max_age BETWEEN 1 AND 63072000),
    ADD COLUMN redirect_to  UUID REFERENCES domains (id) ON DELETE SET NULL,
    ADD CONSTRAINT domains_no_self_redirect CHECK (redirect_to IS DISTINCT FROM id);
