-- Interface language per user, and the language of alert messages per chat channel.
--
-- users.language: the code of the language a user chose (or the one negotiated at their first
-- signed-in request). NULL means none stored yet, so the cookie and Accept-Language decide.
-- alert_channels.language: the language one chat channel receives its alert text in. Existing
-- channels keep English, which is what they received before.
--
-- Two nullable or constant-default columns on existing tables: a metadata-only change in
-- Postgres, safe while the previous panel version still runs (it ignores both columns). The
-- application checks the code against its table of languages; the CHECK only keeps the shape
-- of a language tag, so adding a language needs no migration.
-- To undo: ALTER TABLE users DROP COLUMN language; ALTER TABLE alert_channels DROP COLUMN language;
-- and DELETE FROM _sqlx_migrations WHERE version = 45.

ALTER TABLE users
    ADD COLUMN language TEXT
        CHECK (language ~ '^[a-z]{2,8}$');

ALTER TABLE alert_channels
    ADD COLUMN language TEXT NOT NULL DEFAULT 'en'
        CHECK (language ~ '^[a-z]{2,8}$');