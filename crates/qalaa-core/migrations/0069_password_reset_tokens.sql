-- One-time tokens for a forgotten password (#309). Only the hash is stored.
-- To undo: DROP TABLE password_reset_tokens;
CREATE TABLE password_reset_tokens (
    token_hash bytea PRIMARY KEY,
    user_id    uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
