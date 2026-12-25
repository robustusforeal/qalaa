-- Vulnerability scan of an image before it is deployed.
--
-- Two new tables, nothing existing is altered, so this is safe to apply while the previous
-- panel version still runs (it ignores both tables, and an app without a policy row is not
-- scanned).
-- To undo: DROP TABLE deployment_scans; DROP TABLE scan_policies; and
-- DELETE FROM _sqlx_migrations WHERE version = 46.

-- The scan rule of one app. A missing row means 'off'. 'warn' records the findings and
-- deploys anyway; 'block' refuses the deploy when a finding at or above the threshold exists.
CREATE TABLE scan_policies (
    app_id    UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    mode      TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'warn', 'block')),
    threshold TEXT NOT NULL DEFAULT 'critical' CHECK (threshold IN ('low', 'medium', 'high', 'critical'))
);

-- What the scan of one deployment found. One row per deployment that was scanned.
CREATE TABLE deployment_scans (
    deployment_id UUID PRIMARY KEY REFERENCES deployments(id) ON DELETE CASCADE,
    app_id        UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    mode          TEXT NOT NULL CHECK (mode IN ('warn', 'block')),
    threshold     TEXT NOT NULL CHECK (threshold IN ('low', 'medium', 'high', 'critical')),
    status        TEXT NOT NULL CHECK (status IN ('clean', 'findings', 'blocked', 'unavailable')),
    -- An Owner deployed although the rule would have refused it.
    overridden    BOOLEAN NOT NULL DEFAULT false,
    critical      INTEGER NOT NULL DEFAULT 0 CHECK (critical >= 0),
    high          INTEGER NOT NULL DEFAULT 0 CHECK (high >= 0),
    medium        INTEGER NOT NULL DEFAULT 0 CHECK (medium >= 0),
    low           INTEGER NOT NULL DEFAULT 0 CHECK (low >= 0),
    unknown       INTEGER NOT NULL DEFAULT 0 CHECK (unknown >= 0),
    -- The worst findings, at most 200: [{id, severity, package, installed, fixed}].
    findings      JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- More findings existed than are kept in the list.
    truncated     BOOLEAN NOT NULL DEFAULT false,
    -- Why the scan did not run, for status 'unavailable'. Never holds output of the app.
    note          TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    scanned_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX deployment_scans_app_idx ON deployment_scans (app_id, scanned_at DESC);
