#!/bin/sh
# Host-side updater of the Qalaa panel. systemd runs it as root when the panel writes an
# update request (docs/self-update.md). It never trusts the request: every field is checked
# again, the archive is verified against the release checksum list, the database is backed
# up first, and the old program is put back if the new one does not answer its health check.
#
#   sh scripts/qalaa-self-update.sh
#
# Settings (environment, all optional):
#   QALAA_UPDATE_KEEP        database dumps kept after a successful update (5)
#   QALAA_REQUIRE_COSIGN     1: refuse to update when cosign is not installed
#   QALAA_UPDATE_DIR         where the panel writes "request"      (/var/lib/qalaa/update)
#   QALAA_UPDATE_RESULT_DIR  root-owned: "result", "backups"       (/var/lib/qalaa-update)
#   QALAA_ENV_FILE           the panel's environment file          (/etc/qalaa/qalaa.env)
#   QALAA_BIN_DIR            where qalaa-web is installed          (/usr/local/bin)
#   QALAA_SERVICE            the systemd unit of the panel         (qalaa)
set -eu
umask 077

REQ_DIR="${QALAA_UPDATE_DIR:-/var/lib/qalaa/update}"
OUT_DIR="${QALAA_UPDATE_RESULT_DIR:-/var/lib/qalaa-update}"
ENV_FILE="${QALAA_ENV_FILE:-/etc/qalaa/qalaa.env}"
BIN_DIR="${QALAA_BIN_DIR:-/usr/local/bin}"
SERVICE="${QALAA_SERVICE:-qalaa}"
BASE="https://github.com/robustusforeal/qalaa/releases/download"
HEALTH_TRIES=30
KEEP="${QALAA_UPDATE_KEEP:-5}"
case "$KEEP" in '' | *[!0-9]* | 0*) KEEP=5 ;; *) ;; esac

NIL_ID=00000000-0000-0000-0000-000000000000
ID=$NIL_ID
VERSION=0.0.0
BACKUP=""
SIGNATURE=""
WORK=""
ACTIVE=0
PREV=""

# shellcheck disable=SC2329 # called by the trap
cleanup() {
  if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
  if [ "$ACTIVE" -eq 1 ]; then rm -f "$OUT_DIR/active"; fi
}
trap cleanup EXIT

# write_result <succeeded|failed|rolled_back> <code>
write_result() {
  tmp="$OUT_DIR/result-new"
  rm -f "$tmp"
  printf 'id=%s\nstatus=%s\nversion=%s\ncode=%s\nbackup=%s\nsignature=%s\nfinished=%s\n' \
    "$ID" "$1" "$VERSION" "$2" "$BACKUP" "$SIGNATURE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$tmp"
  chmod 644 "$tmp"
  mv -f "$tmp" "$OUT_DIR/result"
}

# fail <code>: the update did not happen and nothing was changed
fail() {
  write_result failed "$1"
  echo "update failed: $1" >&2
  exit 1
}

# env_value <NAME>: the last NAME=value line of the env file, without quotes
env_value() {
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# urldecode <text>: percent-decoding with POSIX awk only
urldecode() {
  printf '%s' "$1" | awk '{
    out = ""; n = length($0); i = 1
    while (i <= n) {
      c = substr($0, i, 1)
      if (c == "%" && i + 2 <= n && substr($0, i + 1, 2) ~ /^[0-9A-Fa-f][0-9A-Fa-f]$/) {
        hi = index("0123456789ABCDEF", toupper(substr($0, i + 1, 1))) - 1
        lo = index("0123456789ABCDEF", toupper(substr($0, i + 2, 1))) - 1
        out = out sprintf("%c", hi * 16 + lo)
        i += 3
      } else { out = out c; i += 1 }
    }
    printf "%s", out
  }'
}

# setenv <NAME> <value>: export it only when it is not empty
setenv() { [ -z "$2" ] || export "$1=$2"; }

# with_db <url> <command...>: runs the command with the connection of a postgres:// URL in
# its environment, never in its arguments, so the password is not in the process list.
with_db() (
  url="$1"
  shift
  rest="${url#*://}"
  authority="${rest%%/*}"
  path="${rest#"$authority"}"
  path="${path#/}"
  query=""
  case "$path" in *\?*) query="${path#*\?}" ;; *) ;; esac
  userinfo=""
  case "$authority" in *@*) userinfo="${authority%@*}" ;; *) ;; esac
  hostport="${authority##*@}"
  pass=""
  case "$userinfo" in *:*) pass="${userinfo#*:}" ;; *) ;; esac
  host="${hostport%%:*}"
  port=""
  case "$hostport" in
    \[*\]*)
      host="${hostport%%\]*}"
      host="${host#\[}"
      port="${hostport#*\]}"
      port="${port#:}"
      ;;
    *:*) port="${hostport#*:}" ;;
    *) ;;
  esac
  sslmode=""
  case "&$query&" in
    *\&sslmode=*)
      sslmode="${query#*sslmode=}"
      sslmode="${sslmode%%&*}"
      ;;
    *) ;;
  esac
  setenv PGHOST "$(urldecode "$host")"
  setenv PGPORT "$port"
  setenv PGUSER "$(urldecode "${userinfo%%:*}")"
  setenv PGPASSWORD "$(urldecode "$pass")"
  setenv PGDATABASE "$(urldecode "${path%%\?*}")"
  setenv PGSSLMODE "$sslmode"
  exec "$@"
)

# db_migrations: how many migrations the database has applied (empty when it cannot be read)
db_migrations() {
  with_db "$DB_URL" psql -X -A -t -c "SELECT count(*) FROM _sqlx_migrations" 2>/dev/null || true
}

# prune_backups: keep the newest $KEEP dumps; the time in the name sorts them
prune_backups() {
  find "$OUT_DIR/backups" -type f -name 'qalaa-*-before-*.dump' | sort -r |
    tail -n +"$((KEEP + 1))" | while IFS= read -r old; do rm -f "$old"; done
}

# restore_database <url> <dump> <work file>: puts the database back to the dump, in one
# transaction. Everything this role owns in "public" is dropped first: pg_restore --clean only
# drops what is in the dump, so tables added by newer migrations would block it or survive it.
restore_database() {
  cat >"$3" <<'SQL' || return 1
SET client_min_messages = warning;
DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT c.oid::regclass::text AS name,
           CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
                          WHEN 'S' THEN 'SEQUENCE' WHEN 'f' THEN 'FOREIGN TABLE'
                          ELSE 'TABLE' END AS kind
      FROM pg_class c
     WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p','v','m','S','f')
       AND c.relowner = current_user::regrole
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                        AND d.objid = c.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('DROP %s IF EXISTS %s CASCADE', r.kind, r.name);
  END LOOP;
  FOR r IN
    SELECT p.oid::regprocedure::text AS name FROM pg_proc p
     WHERE p.pronamespace = 'public'::regnamespace AND p.proowner = current_user::regrole
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                        AND d.objid = p.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('DROP ROUTINE IF EXISTS %s CASCADE', r.name);
  END LOOP;
  FOR r IN
    SELECT t.oid::regtype::text AS name FROM pg_type t
     WHERE t.typnamespace = 'public'::regnamespace AND t.typowner = current_user::regrole
       AND t.typtype IN ('e','d')
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass
                        AND d.objid = t.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('DROP TYPE IF EXISTS %s CASCADE', r.name);
  END LOOP;
END
$$;
SQL
  pg_restore --no-owner -f - "$2" >>"$3" || return 1
  # a pg_restore from Postgres 17 or later sets this, and an older server rejects it
  sed -i '1,/^COPY /s/^SET transaction_timeout = 0;$//' "$3" || return 1
  with_db "$1" psql -X -q -v ON_ERROR_STOP=1 --single-transaction -f "$3" >/dev/null
}

# restore_binaries: put the saved programs back, each with an atomic rename. Returns 1 if any
# one could not be restored; the saved copies stay in $PREV either way.
restore_binaries() {
  rc=0
  for name in qalaa-web qalaa-proxy; do
    if [ -f "$PREV/$name" ]; then
      if ! install -m 0755 "$PREV/$name" "$BIN_DIR/$name-new" || ! mv -f "$BIN_DIR/$name-new" "$BIN_DIR/$name"; then
        rc=1
      fi
    fi
  done
  return "$rc"
}

healthy() {
  bind="$(env_value QALAA_BIND)"
  i=0
  while [ "$i" -lt "$HEALTH_TRIES" ]; do
    if QALAA_BIND="${bind:-127.0.0.1:3000}" "$BIN_DIR/qalaa-web" --healthcheck >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  return 1
}

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 1
fi
mkdir -p "$OUT_DIR/backups"
chmod 755 "$OUT_DIR"

REQ="$REQ_DIR/request"
if [ ! -f "$REQ" ] || [ -L "$REQ" ]; then
  # nothing to do, or something that is not a plain file: never follow it
  rm -f "$REQ"
  exit 0
fi
TEXT="$(head -c 2048 "$REQ")"
# "active" is in place before the request goes, so the panel never sees a gap in between
ACTIVE=1
: >"$OUT_DIR/active"
chmod 644 "$OUT_DIR/active"
rm -f "$REQ"

REQ_ID="" REQ_TAG="" REQ_VERSION="" REQ_ASSET="" REQ_SHA=""
while IFS='=' read -r key value; do
  case "$key" in
    id) REQ_ID="$value" ;;
    tag) REQ_TAG="$value" ;;
    version) REQ_VERSION="$value" ;;
    asset) REQ_ASSET="$value" ;;
    sha256) REQ_SHA="$value" ;;
    *) ;;
  esac
done <<EOF
$TEXT
EOF

if printf '%s' "$REQ_ID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'; then
  ID="$REQ_ID"
fi
if printf '%s' "$REQ_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  VERSION="$REQ_VERSION"
else
  fail request_invalid
fi

case "$(uname -m)" in
  x86_64 | amd64) ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=aarch64 ;;
  *) fail request_invalid ;;
esac
EXPECTED_ASSET="qalaa-$VERSION-linux-$ARCH.tar.gz"
if [ "$ID" = "$NIL_ID" ] || [ "$REQ_TAG" != "v$VERSION" ] || [ "$REQ_ASSET" != "$EXPECTED_ASSET" ] ||
  ! printf '%s' "$REQ_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  fail request_invalid
fi

CURRENT="$("$BIN_DIR/qalaa-web" --version 2>/dev/null | awk '{print $2}')"
if [ "$CURRENT" = "$VERSION" ]; then
  fail not_newer
fi

if [ "${QALAA_REQUIRE_COSIGN:-0}" = "1" ] && ! command -v cosign >/dev/null 2>&1; then
  fail cosign_missing
fi

# 1. back up the database before anything else changes
DB_URL="$(env_value QALAA_DATABASE_URL)"
if [ -z "$DB_URL" ]; then
  DB_FILE="$(env_value QALAA_DATABASE_URL_FILE)"
  if [ -n "$DB_FILE" ] && [ -f "$DB_FILE" ]; then DB_URL="$(head -n 1 "$DB_FILE")"; fi
fi
[ -n "$DB_URL" ] || fail backup_failed
BACKUP="$OUT_DIR/backups/qalaa-$(date -u +%Y%m%dT%H%M%SZ)-before-$VERSION.dump"
if ! with_db "$DB_URL" pg_dump --format=custom --file "$BACKUP" 2>/dev/null; then
  rm -f "$BACKUP"
  BACKUP=""
  fail backup_failed
fi
chmod 600 "$BACKUP"
BEFORE_MIG="$(db_migrations)"

# 2. download and verify: the sums must agree with the request and with the release list
WORK="$(mktemp -d)"
curl -fsSL --proto '=https' --tlsv1.2 --max-time 600 -o "$WORK/archive" \
  "$BASE/$REQ_TAG/$EXPECTED_ASSET" || fail download_failed
curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 -o "$WORK/sums" \
  "$BASE/$REQ_TAG/SHA256SUMS" || fail download_failed
# The signature proves the list came from this repository's release workflow for this tag.
# HOME: systemd gives a system service none, and cosign keeps its trust root under it.
if command -v cosign >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 -o "$WORK/sums.sigstore.json" \
    "$BASE/$REQ_TAG/SHA256SUMS.sigstore.json" || fail download_failed
  HOME="$WORK" cosign verify-blob \
    --bundle "$WORK/sums.sigstore.json" \
    --certificate-identity "https://github.com/robustusforeal/qalaa/.github/workflows/release.yml@refs/tags/$REQ_TAG" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$WORK/sums" >/dev/null 2>&1 || fail signature_mismatch
  SIGNATURE=verified
else
  SIGNATURE=not_checked
  echo "WARNING: cosign is not installed, so the release signature was NOT checked." >&2
fi
LISTED="$(awk -v f="$EXPECTED_ASSET" '$2 == f || $2 == "*" f {print $1; exit}' "$WORK/sums")"
[ -n "$LISTED" ] || fail checksum_missing
ACTUAL="$(sha256sum "$WORK/archive" | awk '{print $1}')"
if [ "$ACTUAL" != "$REQ_SHA" ] || [ "$ACTUAL" != "$LISTED" ]; then
  fail checksum_mismatch
fi

# 3. unpack and try the new program before it replaces anything
mkdir "$WORK/x"
tar -xzf "$WORK/archive" -C "$WORK/x" || fail unpack_failed
NEW="$WORK/x/qalaa-$VERSION-linux-$ARCH"
[ -x "$NEW/qalaa-web" ] || fail unpack_failed
[ "$("$NEW/qalaa-web" --version 2>/dev/null | awk '{print $2}')" = "$VERSION" ] || fail unpack_failed

# 4. keep the old programs (outside the work folder, so they survive whatever happens), then
# put the new ones in place with an atomic rename each
PREV="$OUT_DIR/previous"
rm -rf "$PREV"
mkdir "$PREV"
for name in qalaa-web qalaa-proxy; do
  if [ -f "$BIN_DIR/$name" ]; then cp -p "$BIN_DIR/$name" "$PREV/$name" || fail install_failed; fi
done
for name in qalaa-web qalaa-proxy; do
  if [ -f "$PREV/$name" ] && [ -f "$NEW/$name" ]; then
    if ! install -m 0755 "$NEW/$name" "$BIN_DIR/$name-new" || ! mv -f "$BIN_DIR/$name-new" "$BIN_DIR/$name"; then
      restore_binaries || true
      fail install_failed
    fi
  fi
done

# 5. restart and check; go back when the new one is not healthy
systemctl restart "$SERVICE" || true
if healthy; then
  write_result succeeded ok
  prune_backups || echo "old database dumps could not be removed" >&2
  exit 0
fi
# The new version may have applied migrations that the old program does not know, and then
# it cannot start on that database. When the count changed (or cannot be read), the database
# is restored from the backup taken above. Writes made since then are lost.
systemctl stop "$SERVICE" || true
AFTER_MIG="$(db_migrations)"
if [ -z "$BEFORE_MIG" ] || [ "$BEFORE_MIG" != "$AFTER_MIG" ]; then
  if ! restore_database "$DB_URL" "$BACKUP" "$WORK/restore.sql" 2>/dev/null; then
    # The restore changed nothing (one transaction), so the database is still the new one and
    # the old program may not start on it. Start what we can and say how to finish by hand.
    restore_binaries || true
    systemctl start "$SERVICE" || true
    write_result failed health_failed_rollback_failed
    echo "rollback failed: the database was not restored. Backup: $BACKUP. See docs/self-update.md, \"When the rollback fails\"." >&2
    exit 1
  fi
fi
restore_binaries || true
systemctl start "$SERVICE" || true
if healthy; then
  write_result rolled_back health_failed_rolled_back
else
  write_result failed health_failed_rollback_failed
fi
exit 1