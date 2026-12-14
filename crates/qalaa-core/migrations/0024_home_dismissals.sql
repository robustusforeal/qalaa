-- Home page: a user can dismiss an item in "Needs attention". The fingerprint is the state of
-- the problem when it was dismissed (a failure id, an outage start, a due time). The item
-- comes back when the problem state no longer matches it.
--
-- New table only, so this is safe to apply while the previous panel version still runs.
-- To undo: DROP TABLE home_dismissals.
CREATE TABLE home_dismissals (
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_key     TEXT NOT NULL CHECK (length(item_key) BETWEEN 1 AND 200),
    fingerprint  TEXT NOT NULL CHECK (length(fingerprint) <= 200),
    dismissed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, item_key)
);
