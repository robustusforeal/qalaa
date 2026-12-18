-- Preview deployments for pull requests. Only new tables: nothing existing is altered, so
-- this is safe to apply while the previous panel version still runs.
-- To undo: DROP TABLE app_previews; DROP TABLE app_preview_config;

-- The settings of one git app. A row exists only after the page was saved once; no row
-- means previews are off. `secret_names` is the allow-list of the app's secrets a preview
-- receives (a JSON array of names). Empty means none.
CREATE TABLE app_preview_config (
    app_id        UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    enabled       BOOLEAN NOT NULL DEFAULT false,
    base_domain   TEXT NOT NULL DEFAULT '' CHECK (length(base_domain) <= 240),
    max_previews  INTEGER NOT NULL DEFAULT 3 CHECK (max_previews BETWEEN 1 AND 10),
    allow_forks   BOOLEAN NOT NULL DEFAULT false,
    secret_names  JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per open pull request that has a preview. The preview itself is an ordinary app
-- row of its own (its own container, build settings and domain), so it builds and deploys
-- through the normal paths. Deleting that app deletes this row.
CREATE TABLE app_previews (
    preview_app_id  UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    parent_app_id   UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    pr_number       INTEGER NOT NULL CHECK (pr_number BETWEEN 1 AND 999999),
    head_sha        TEXT NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}$'),
    head_branch     TEXT NOT NULL CHECK (length(head_branch) BETWEEN 1 AND 200),
    host            TEXT NOT NULL CHECK (length(host) BETWEEN 3 AND 253),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (parent_app_id, pr_number)
);
