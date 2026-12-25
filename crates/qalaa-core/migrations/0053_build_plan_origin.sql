-- Where the saved build plan came from: a preview ("Detect now") or a build, which commit was
-- looked at, and the order of the look, so an older look never replaces a newer one.
--
-- Safe while the previous panel version runs: the columns allow NULL and the old code never
-- reads them. To undo: drop the three columns and the sequence.
CREATE SEQUENCE build_plan_look;
ALTER TABLE app_build_config
    ADD COLUMN plan_source TEXT CHECK (plan_source IN ('build', 'preview')),
    ADD COLUMN plan_commit TEXT CHECK (length(plan_commit) <= 64),
    ADD COLUMN plan_look BIGINT;
