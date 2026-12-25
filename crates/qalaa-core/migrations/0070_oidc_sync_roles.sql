-- Opt-in: company sign-in recomputes the role from the provider's groups (#318).
-- To undo: ALTER TABLE oidc_settings DROP COLUMN sync_roles;
ALTER TABLE oidc_settings ADD COLUMN sync_roles BOOLEAN NOT NULL DEFAULT false;
