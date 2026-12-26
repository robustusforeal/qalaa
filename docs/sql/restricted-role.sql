-- The database role the panel runs as: it can read and write its tables, but it cannot change
-- or delete audit rows and cannot change the schema. See docs/hardening.md.
--
-- Run it on the panel database, as the role that runs migrations (the owner of the tables),
-- after the panel has started once. It also needs the right to create roles.
-- Change the password first.
CREATE ROLE qalaa_app LOGIN PASSWORD 'CHANGE_ME';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO qalaa_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO qalaa_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO qalaa_app;
-- Tables and sequences that later versions add get the same rights.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO qalaa_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO qalaa_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM qalaa_app;
REVOKE INSERT, UPDATE, DELETE ON _sqlx_migrations FROM qalaa_app;
-- An export record is written once, then only marked verified.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_exports FROM qalaa_app;
GRANT INSERT (first_id, last_id, row_count, object_key, file_sha256, prev_sha256, stored_size, stored_sha256),
      UPDATE (verified_at) ON audit_exports TO qalaa_app;
GRANT EXECUTE ON FUNCTION audit_prune_exported(integer) TO qalaa_app;
