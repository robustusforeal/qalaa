#!/bin/sh
# Test of the sealing key step of install.sh: it must never add a second key.
set -eu

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Only the key functions; the rest of the installer needs root and the network.
sed -n -e '/^KEY_LINE=/p' -e '/^has_key() {$/,/^}$/p' -e '/^ensure_key() {$/,/^}$/p' \
  "$(dirname "$0")/../install.sh" >"$work/key.sh"
# shellcheck disable=SC1091
. "$work/key.sh"

say() { printf '%s\n' "$*" >>"$work/out"; }
UNIT=""
systemctl() { printf '%s\n' "$UNIT"; }
ENV_FILE="$work/qalaa.env"
fail() { echo "install-test: $1" >&2; exit 1; }

# run NAME UPGRADE CONTENT WANTED_GENERATED_KEYS ('-' as CONTENT means no env file)
run() {
  rm -f "$ENV_FILE" "$work/out"
  [ "$3" = "-" ] || printf '%s\n' "$3" >"$ENV_FILE"
  # shellcheck disable=SC2034
  UPGRADE="$2"
  ensure_key
  got=0
  [ ! -f "$ENV_FILE" ] || got="$(grep -c '^QALAA_SECRET_KEY=.\{44\}$' "$ENV_FILE" || true)"
  [ "$got" = "$4" ] || fail "$1: $got generated keys, wanted $4"
}

run "fresh install" 0 - 1
run "env file without a key" 0 "QALAA_BIND=127.0.0.1:3000" 1
run "key file" 0 "QALAA_SECRET_KEY_FILE=/etc/qalaa/key" 0
run "upgrade without a key" 1 "QALAA_BIND=127.0.0.1:3000" 0
grep -q WARNING "$work/out" || fail "upgrade without a key did not warn"
run "retired key only" 0 "QALAA_SECRET_KEY_OLD=abc" 1

run "existing key" 1 "QALAA_SECRET_KEY=abc" 0
[ "$(cat "$ENV_FILE")" = "QALAA_SECRET_KEY=abc" ] || fail "existing key was changed"

UNIT='Environment="QALAA_SECRET_KEY_FILE=/etc/qalaa/key"'
run "key in a drop-in" 0 - 0
printf 'QALAA_SECRET_KEY=abc\n' >"$work/extra.env"
UNIT="EnvironmentFile=-$work/extra.env"
run "key in another EnvironmentFile" 0 - 0

echo "install-test: ok"
