-- A restricted panel role (docs/sql/restricted-role.sql) records audit exports and marks
-- them verified. It gets no more than that on installs where the script already ran.
-- It is told apart by what that script sets up: it runs the panel (writes users) and only
-- appends to audit_log. Other roles keep their grants.
--
-- No schema change, so it is safe while the previous panel version still runs.
-- To undo: GRANT INSERT, UPDATE, DELETE ON audit_exports TO the panel role.

DO $do$
DECLARE
    r text;
BEGIN
    FOR r IN
        SELECT DISTINCT g.rolname
          FROM pg_class c
         CROSS JOIN LATERAL aclexplode(c.relacl) a
          JOIN pg_roles g ON g.oid = a.grantee
         WHERE c.oid = 'audit_exports'::regclass
           AND a.grantee <> c.relowner
           AND a.privilege_type IN ('UPDATE', 'DELETE')
           AND has_table_privilege(g.oid, 'users', 'UPDATE')
           AND has_table_privilege(g.oid, 'audit_log', 'INSERT')
           AND NOT has_table_privilege(g.oid, 'audit_log', 'UPDATE')
           AND NOT has_table_privilege(g.oid, 'audit_log', 'DELETE')
    LOOP
        EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_exports FROM %I', r);
        EXECUTE format(
            'GRANT INSERT (first_id, last_id, row_count, object_key, file_sha256, prev_sha256,
                           stored_size, stored_sha256),
                   UPDATE (verified_at) ON audit_exports TO %I', r);
    END LOOP;
END;
$do$;
