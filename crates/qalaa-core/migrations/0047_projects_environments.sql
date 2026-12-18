-- Projects with named environments (staging, production, ...). Every app belongs to one
-- environment of one project.
--
-- Two new tables and two columns on `apps`. Existing apps land in a default project with the
-- one environment `production`, through the column default, so the panel keeps behaving as
-- before and a previous panel version that inserts apps without these columns still works.
-- Secrets, env values and domains stay per app: nothing is shared between environments.
--
-- `component` is the name an app has inside its project, the same in every environment. An
-- app name is unique across the panel (containers, volumes and domains are built from it), so
-- two environments cannot both hold an app called `web`; the staging app is `web-staging` and
-- both carry the component `web`. A promotion goes to the app of the same component in the
-- target environment. NULL means the app name is the component.
-- To undo: DROP INDEX apps_environment_component;
--   ALTER TABLE apps DROP COLUMN component, DROP COLUMN environment_id;
--   DROP TABLE project_environments; DROP TABLE projects;
--   and DELETE FROM _sqlx_migrations WHERE version = 47.

CREATE TABLE projects (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,29}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE project_environments (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,29}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, name)
);

INSERT INTO projects (id, name)
VALUES ('00000000-0000-4000-8000-000000000001', 'default');

INSERT INTO project_environments (id, project_id, name)
VALUES ('00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000001', 'production');

ALTER TABLE apps
    ADD COLUMN environment_id UUID NOT NULL
        DEFAULT '00000000-0000-4000-8000-000000000002'
        REFERENCES project_environments(id) ON DELETE RESTRICT,
    ADD COLUMN component TEXT CHECK (component ~ '^[a-z][a-z0-9-]{0,39}$');

CREATE UNIQUE INDEX apps_environment_component ON apps (environment_id, COALESCE(component, name));
