-- Phase 1a: accounts, sessions, second factor, invites and the one-time setup token.
-- Only hashes of bearer secrets (session id, invite token, setup token, recovery codes)
-- are stored. The TOTP secret is stored encrypted (AES-256-GCM), never in clear.
CREATE TABLE users (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username          TEXT NOT NULL UNIQUE CHECK (username = lower(username) AND length(username) BETWEEN 3 AND 64),
    password_hash     TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
    totp_secret_enc   BYTEA,
    totp_enrolled_at  TIMESTAMPTZ,
    totp_last_step    BIGINT NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- At most one owner.
CREATE UNIQUE INDEX users_single_owner ON users ((role)) WHERE role = 'owner';

CREATE TABLE sessions (
    id_hash       BYTEA PRIMARY KEY CHECK (length(id_hash) = 32),
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stage         TEXT NOT NULL CHECK (stage IN ('password_ok', 'full')),
    csrf_token    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

CREATE TABLE recovery_codes (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL CHECK (length(code_hash) = 32),
    used_at    TIMESTAMPTZ,
    UNIQUE (user_id, code_hash)
);

CREATE TABLE invites (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  BYTEA NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    role        TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    created_by  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);

-- Single row: hash of the one-time token printed to the server log at startup.
CREATE TABLE setup_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash  BYTEA NOT NULL CHECK (length(token_hash) = 32),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
