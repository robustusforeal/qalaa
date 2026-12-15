-- Volume backups: pause the app while its volume is copied.
--
-- One column, safe to apply while the previous panel version still runs (it ignores it).
-- To undo: ALTER TABLE backup_targets DROP COLUMN pause_app; and DELETE FROM _sqlx_migrations
-- WHERE version = 27.

ALTER TABLE backup_targets ADD COLUMN pause_app BOOLEAN NOT NULL DEFAULT false;
