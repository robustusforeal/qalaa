-- The compose file of each successful deploy of a stack, newest few only, so that an
-- earlier one can be put back into the editor.
CREATE TABLE stack_versions (
    id          bigserial PRIMARY KEY,
    app_id      uuid NOT NULL REFERENCES app_stacks(app_id) ON DELETE CASCADE,
    compose     text NOT NULL,
    deployed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX stack_versions_app ON stack_versions (app_id, id DESC);
