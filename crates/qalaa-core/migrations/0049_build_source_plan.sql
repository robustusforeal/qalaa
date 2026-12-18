-- Building from source without a Dockerfile: the commands the user chose instead of the
-- detected ones (empty means "use the detected command"), and the last plan detected for
-- the app, stored as JSON so the page can show it before the next build.
--
-- Safe while the previous panel version runs: the columns have defaults or allow NULL and
-- the old code never reads them. To undo: drop the four columns.
ALTER TABLE app_build_config
    ADD COLUMN plan_install TEXT NOT NULL DEFAULT '' CHECK (length(plan_install) <= 500),
    ADD COLUMN plan_build TEXT NOT NULL DEFAULT '' CHECK (length(plan_build) <= 500),
    ADD COLUMN plan_start TEXT NOT NULL DEFAULT '' CHECK (length(plan_start) <= 500),
    ADD COLUMN detected_plan JSONB;
