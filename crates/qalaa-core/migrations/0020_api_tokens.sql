-- Personal API tokens for CI/CD. Only the SHA-256 of a token is stored; the token itself
-- is shown once when it is created. `role` is the cap chosen at creation; at use time the
-- effective role is the lower of this and the owner's current role.
CREATE TABLE api_tokens (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    role          TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
    token_hash    BYTEA NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    -- Last four characters of the token, to tell tokens apart in the list.
    hint          TEXT NOT NULL CHECK (length(hint) = 4),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ
);
CREATE INDEX api_tokens_user_idx ON api_tokens (user_id);

-- API calls are audited with the token as the actor.
ALTER TABLE audit_log DROP CONSTRAINT audit_log_actor_kind_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_kind_check
    CHECK (actor_kind IN ('user', 'system', 'token'));
