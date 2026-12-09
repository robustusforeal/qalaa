-- Phase 1c. Additive only, so the previous panel version keeps working while this applies.
-- Neither table has a trigger, and the audit log is not touched.

-- A rollback is a deployment that re-runs a digest saved by an earlier successful one.
-- The new column is nullable with no default, so no row is rewritten.
ALTER TABLE deployments
    ADD COLUMN rollback_of UUID REFERENCES deployments(id) ON DELETE SET NULL;
CREATE INDEX deployments_rollback_of_idx ON deployments (rollback_of) WHERE rollback_of IS NOT NULL;

-- Names and change times of an app's env vars. Values stay only in apps.env_enc,
-- encrypted. A name that has no row here was set before this table existed.
CREATE TABLE app_env_meta (
    app_id      UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK (name ~ '^[A-Za-z_][A-Za-z0-9_]*$' AND length(name) <= 128),
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, name)
);
