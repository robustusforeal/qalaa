-- A gradual rollout in progress: the new container gets `percent` of the requests while
-- the app's current container keeps the rest. Its deployment stays 'running' until the
-- rollout is promoted or aborted, so no other deploy of the app can start meanwhile.
CREATE TABLE rollouts (
    app_id        uuid        PRIMARY KEY REFERENCES apps (id) ON DELETE CASCADE,
    deployment_id uuid        NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    container     text        NOT NULL,
    digest        text        NOT NULL,
    percent       smallint    NOT NULL CHECK (percent BETWEEN 1 AND 99),
    sticky        boolean     NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
