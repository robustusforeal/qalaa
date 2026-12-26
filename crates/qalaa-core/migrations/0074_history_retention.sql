-- How long deploy, build and cleanup history is kept, set on the panel update page. NULL
-- keeps everything, which is what every install starts with: nothing is removed until the
-- Owner chooses a number of days. The previous panel version ignores the column.
ALTER TABLE update_settings
    ADD COLUMN history_days INTEGER CHECK (history_days BETWEEN 30 AND 3650);
