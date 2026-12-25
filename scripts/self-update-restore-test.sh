#!/bin/sh
# Test of the database rollback of qalaa-self-update.sh against a real Postgres: after a newer
# migration added tables, restoring the earlier dump must work and leave none of them behind.
# QALAA_TEST_DATABASE_URL names a database whose role may create databases.
set -eu

base="${QALAA_TEST_DATABASE_URL:?set QALAA_TEST_DATABASE_URL}"
db="qalaa_restore_test_$$"
url="${base%/*}/$db"
work="$(mktemp -d)"
trap 'psql -X -q -d "$base" -c "DROP DATABASE IF EXISTS $db" >/dev/null; rm -rf "$work"' EXIT
sed -n '/^# urldecode /,/^# db_migrations/p;/^restore_database() {$/,/^}$/p' \
  "$(dirname "$0")/qalaa-self-update.sh" >"$work/fn.sh"
# shellcheck disable=SC1091
. "$work/fn.sh"
q() { psql -X -q -A -t -v ON_ERROR_STOP=1 -d "$url" -c "$1"; }
fail() { echo "self-update-restore-test: $1" >&2; exit 1; }

psql -X -q -d "$base" -c "CREATE DATABASE $db" >/dev/null
q "CREATE TABLE _sqlx_migrations (version int PRIMARY KEY);
   CREATE TABLE apps (id serial PRIMARY KEY, name text);
   INSERT INTO _sqlx_migrations VALUES (1); INSERT INTO apps (name) VALUES ('before')"
pg_dump -d "$url" --format=custom --file "$work/dump"

newer="CREATE TABLE rollouts (id serial PRIMARY KEY, app int REFERENCES apps (id));
  CREATE TYPE phase AS ENUM ('a');
  CREATE FUNCTION noop() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
  CREATE TRIGGER t BEFORE INSERT ON apps FOR EACH ROW EXECUTE FUNCTION noop();
  INSERT INTO _sqlx_migrations VALUES (2)"
q "$newer"
q "UPDATE apps SET name = 'after'"

# a client newer than the server writes settings the server does not know
pg_restore() { echo 'SET transaction_timeout = 0;'; command pg_restore "$@"; }
restore_database "$url" "$work/dump" "$work/restore.sql" || fail "restore failed"
[ "$(q 'SELECT count(*) FROM _sqlx_migrations')" = 1 ] || fail "migrations were not rewound"
[ "$(q 'SELECT name FROM apps')" = before ] || fail "data was not restored"
[ -z "$(q "SELECT to_regclass('rollouts')")" ] || fail "the newer table survived"
q "$newer" || fail "the newer migration does not apply again"
echo "self-update-restore-test: ok"
