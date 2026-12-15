-- Move one app to another server, on the recovery checklist machinery.
--
-- A move is a recovery of one app from a server that is still alive, so it reuses the two
-- tables of migration 28. Two changes, both safe to apply while the previous panel version
-- still runs (it ignores the new column and never reads the new step kinds):
--   * recoveries.kind tells a recovery ('recovery') from a move ('move');
--   * the step kinds gain 'backup' (a fresh backup before the move) and 'stop' (the old
--     copy is stopped, never deleted, after the new one serves).
-- Both tables are tiny, so the check is replaced in one go.
-- To undo: DELETE FROM recoveries WHERE kind = 'move'; then restore the old check
-- (kind IN ('move', 'deploy', 'restore', 'health', 'domains')), ALTER TABLE recoveries DROP
-- COLUMN kind; and DELETE FROM _sqlx_migrations WHERE version = 29.

ALTER TABLE recoveries
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'recovery' CHECK (kind IN ('recovery', 'move'));

ALTER TABLE recovery_steps DROP CONSTRAINT recovery_steps_kind_check;
ALTER TABLE recovery_steps ADD CONSTRAINT recovery_steps_kind_check
    CHECK (kind IN ('move', 'deploy', 'restore', 'health', 'domains', 'backup', 'stop'));
