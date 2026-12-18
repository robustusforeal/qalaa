-- Settings of the panel's own update check. One row; the Owner may opt in to pre-releases.
--
-- One new table, no change to existing ones: safe to apply while the previous panel version
-- still runs. The update request and its result are files for the host-side script, not
-- rows (docs/self-update.md).
-- To undo: DROP TABLE update_settings; and DELETE FROM _sqlx_migrations WHERE version = 48.

CREATE TABLE update_settings (
    singleton    BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    prereleases  BOOLEAN NOT NULL DEFAULT false,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO update_settings (singleton) VALUES (true);
