-- Public status page: an opt-in page without login that shows only the apps the
-- Owner or an Admin chose.
--
-- New tables only, so this is safe to apply while the previous panel version runs.
-- To undo: drop status_daily, status_monitors and status_page (in that order).

-- The one page. It is off until someone turns it on.
CREATE TABLE status_page (
    singleton   BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled     BOOLEAN NOT NULL DEFAULT false,
    slug        TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
    title       TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 80),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The apps on the page. `name` is the only text about an app that is ever published:
-- it is chosen here and is not the app name, the host or the image.
CREATE TABLE status_monitors (
    app_id    UUID PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    name      TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    position  INTEGER NOT NULL DEFAULT 0
);

-- Health probe results per day, for the 90 day summary. The metrics table keeps raw
-- samples only 48 hours and hourly rows 30 days, so it cannot answer for 90 days.
CREATE TABLE status_daily (
    app_id  UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    day     DATE NOT NULL,
    ok      INTEGER NOT NULL CHECK (ok >= 0),
    total   INTEGER NOT NULL CHECK (total >= ok),
    PRIMARY KEY (app_id, day)
);
