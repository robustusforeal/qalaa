-- A company sign-in is tied to the provider's subject, not only to the email address.
--
-- Two nullable columns on users, so this is safe to apply while the previous panel version
-- still runs. The first company sign-in after the upgrade fills them.
-- To undo: ALTER TABLE users DROP COLUMN oidc_issuer, DROP COLUMN oidc_subject; and
-- DELETE FROM _sqlx_migrations WHERE version = 70.

ALTER TABLE users ADD COLUMN oidc_issuer TEXT, ADD COLUMN oidc_subject TEXT;
