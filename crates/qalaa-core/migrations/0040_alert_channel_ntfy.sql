-- Adds ntfy to the alert channel kinds.
--
-- Safe while the previous panel version runs: it only widens the allowed values.
-- To undo: delete the ntfy row, then restore the old CHECK.
ALTER TABLE alert_channels DROP CONSTRAINT alert_channels_kind_check;
ALTER TABLE alert_channels
    ADD CONSTRAINT alert_channels_kind_check
    CHECK (kind IN ('slack', 'discord', 'telegram', 'ntfy'));
