-- Owner appearance settings: accent color, theme, density and panel name.
--
-- One new table, no change to existing ones, so this is safe to apply while the previous
-- panel version still runs. To undo: DROP TABLE appearance.
--
-- The checks repeat the rules of the application (`appearance.rs`) so a bad value cannot
-- reach the stylesheet even if a row is written by hand.

CREATE TABLE appearance (
    singleton   BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    accent      TEXT NOT NULL DEFAULT '#2f6fdb' CHECK (accent ~ '^#[0-9a-f]{6}$'),
    theme       TEXT NOT NULL DEFAULT 'auto' CHECK (theme IN ('auto', 'light', 'dark')),
    density     TEXT NOT NULL DEFAULT 'comfortable' CHECK (density IN ('comfortable', 'compact')),
    panel_name  TEXT NOT NULL DEFAULT '' CHECK (char_length(panel_name) <= 40),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
