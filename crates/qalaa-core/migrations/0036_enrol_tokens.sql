-- Host-side recovery of a locked-out account (`qalaa-web reset-2fa --user NAME`): the command
-- clears the second factor and stores the hash of a one-time token here. Presenting the token
-- on /recover starts the same enrol-stage session that the setup token or an invite starts.
-- Only the hash is stored.
CREATE TABLE enrol_tokens (
    token_hash  BYTEA PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);
CREATE INDEX enrol_tokens_user_idx ON enrol_tokens (user_id);
