-- A preview whose pull request closed but which could not be removed yet (a deploy was
-- running, or the server was unreachable). The panel retries until it is gone. One additive
-- column, safe while the previous panel version still runs.
-- To undo: ALTER TABLE app_previews DROP COLUMN closing; and
-- DELETE FROM _sqlx_migrations WHERE version = 56.
ALTER TABLE app_previews ADD COLUMN closing BOOLEAN NOT NULL DEFAULT false;
