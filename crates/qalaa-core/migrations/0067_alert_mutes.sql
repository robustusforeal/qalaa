-- A server or an app whose monitoring alerts are recorded and not sent until a set time.
-- To undo: DROP TABLE alert_mutes.
CREATE TABLE alert_mutes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id  UUID REFERENCES servers(id) ON DELETE CASCADE,
    app_id     UUID REFERENCES apps(id) ON DELETE CASCADE,
    until      TIMESTAMPTZ NOT NULL,
    CHECK ((server_id IS NULL) <> (app_id IS NULL))
);
