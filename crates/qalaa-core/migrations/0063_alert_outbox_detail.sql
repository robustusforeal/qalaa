-- The cause of a failure, already redacted, so chat channels and the webhook can say it.
-- To undo: ALTER TABLE alert_outbox DROP COLUMN detail;
ALTER TABLE alert_outbox ADD COLUMN detail text NOT NULL DEFAULT '';
