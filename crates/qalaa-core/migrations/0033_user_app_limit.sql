-- Permissions per app: an Owner may limit a user to chosen apps.
--
-- One nullable column, no default, no rewrite of the table, so it is safe while the
-- previous panel version still runs (it ignores the column). NULL means "no limit", which
-- is what every existing user has, so nobody loses access. A list (even an empty one) limits
-- the user to exactly those apps. The ids are not a foreign key on purpose: an app that is
-- deleted just leaves a harmless id behind. The Owner is never limited (the panel refuses).
-- To undo: ALTER TABLE users DROP COLUMN app_limit; and
-- DELETE FROM _sqlx_migrations WHERE version = 33.

ALTER TABLE users ADD COLUMN app_limit uuid[];
