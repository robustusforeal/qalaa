-- Sign in with an OpenID Connect provider (company account).
--
-- New tables, and one nullable column on users. Nothing is rewritten, so this is safe to
-- apply while the previous panel version still runs (it ignores all of it). With no row in
-- oidc_settings the button is not shown and the route answers 404: every existing install
-- behaves exactly as before.
-- To undo: DROP TABLE oidc_group_roles, oidc_domains, oidc_settings;
-- DROP INDEX users_email_idx; ALTER TABLE users DROP COLUMN email; and
-- DELETE FROM _sqlx_migrations WHERE version = 35.

CREATE TABLE oidc_settings (
    singleton         BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled           BOOLEAN NOT NULL DEFAULT false,
    issuer            TEXT NOT NULL CHECK (issuer LIKE 'https://%' AND length(issuer) <= 500),
    client_id         TEXT NOT NULL CHECK (length(client_id) BETWEEN 1 AND 300),
    -- AES-256-GCM sealed by the panel's secret key. The page never shows it back.
    client_secret_enc BYTEA NOT NULL,
    scopes            TEXT NOT NULL DEFAULT 'openid email profile' CHECK (length(scopes) <= 200),
    groups_claim      TEXT NOT NULL DEFAULT 'groups' CHECK (length(groups_claim) BETWEEN 1 AND 100),
    -- Never 'owner': an Owner stays a local account.
    default_role      TEXT NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('admin', 'viewer')),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The email domains that may sign in, and whether an unknown user of that domain is created.
CREATE TABLE oidc_domains (
    domain    TEXT PRIMARY KEY CHECK (domain = lower(domain) AND length(domain) BETWEEN 3 AND 253),
    auto_join BOOLEAN NOT NULL DEFAULT false
);

-- Provider group name to Qalaa role, used when a user is created.
CREATE TABLE oidc_group_roles (
    group_name TEXT PRIMARY KEY CHECK (length(group_name) BETWEEN 1 AND 200),
    role       TEXT NOT NULL CHECK (role IN ('admin', 'viewer'))
);

-- The address that links a local account to the provider's. Lowercase, optional.
ALTER TABLE users ADD COLUMN email TEXT CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254);
CREATE UNIQUE INDEX users_email_idx ON users (email) WHERE email IS NOT NULL;
