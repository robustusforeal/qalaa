-- Approval and freeze windows for deploys.
--
-- Two new tables, nothing existing is altered, so this is safe to apply while the previous
-- panel version still runs (it ignores them, and an app without a row has no rule).
-- To undo: DROP TABLE deploy_approvals; DROP TABLE deploy_policies; and DELETE FROM
-- _sqlx_migrations WHERE version = 30.

-- The rules of one app. A missing row means no rule.
CREATE TABLE deploy_policies (
    app_id           UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    require_approval BOOLEAN NOT NULL DEFAULT false,
    approval_hours   INTEGER NOT NULL DEFAULT 24 CHECK (approval_hours BETWEEN 1 AND 168),
    -- Bit 0 is Monday, bit 6 is Sunday. Zero means no freeze window.
    freeze_days      SMALLINT NOT NULL DEFAULT 0 CHECK (freeze_days BETWEEN 0 AND 127),
    -- Minutes since midnight UTC: start <= minute < end on each chosen day.
    freeze_start     SMALLINT NOT NULL DEFAULT 0 CHECK (freeze_start BETWEEN 0 AND 1439),
    freeze_end       SMALLINT NOT NULL DEFAULT 0 CHECK (freeze_end BETWEEN 0 AND 1440),
    CHECK (freeze_days = 0 OR freeze_end > freeze_start)
);

-- A deploy waiting for a second person. The deploy itself starts only when it is approved.
CREATE TABLE deploy_approvals (
    id              UUID PRIMARY KEY,
    app_id          UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    digest          TEXT NOT NULL,
    requested_by    UUID NOT NULL,
    -- An Owner asked to override a freeze window when requesting.
    override_freeze BOOLEAN NOT NULL DEFAULT false,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'refused', 'expired')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    decided_by      UUID,
    decided_at      TIMESTAMPTZ
);
-- One open request per app: a second request shows the first.
CREATE UNIQUE INDEX deploy_approvals_one_pending ON deploy_approvals (app_id) WHERE status = 'pending';
CREATE INDEX deploy_approvals_app_idx ON deploy_approvals (app_id, created_at DESC);
