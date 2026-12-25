#!/bin/sh
# Test of qalaa-self-update.sh as a whole, with the network, systemd, cosign and Postgres
# tools replaced by stubs. (self-update-restore-test.sh covers the restore on a real Postgres.)
# shellcheck disable=SC2016 # the stubs must expand when they run, not here
set -eu

script="$(cd "$(dirname "$0")" && pwd)/qalaa-self-update.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "self-update-test: $1" >&2; exit 1; }

case "$(uname -m)" in aarch64 | arm64) arch=aarch64 ;; *) arch=x86_64 ;; esac
asset="qalaa-2.0.0-linux-$arch.tar.gz"
id=11111111-2222-3333-4444-555555555555

# program <file> <version> <healthy: 0 or 1>
program() {
  cat >"$1" <<PROG
#!/bin/sh
case "\$1" in
  --version) echo "qalaa-web $2" ;;
  --healthcheck) exit $((1 - $3)) ;;
esac
PROG
  chmod +x "$1"
}

stubs="$work/stubs"
mkdir "$stubs"
stub() {
  printf '#!/bin/sh\n%s\n' "$2" >"$stubs/$1"
  chmod +x "$stubs/$1"
}
stub id 'echo 0'
stub sleep ':'
stub systemctl 'echo "$*" >>"$T/systemctl.log"'
stub cosign 'exit "${COSIGN_EXIT:-0}"'
stub pg_dump 'while [ "$#" -gt 1 ]; do if [ "$1" = --file ]; then echo dump >"$2"; fi; shift; done'
# the migration count is 1 before the restart and 2 after a new program that migrated
stub psql 'case "$*" in *count*) if grep -q restart "$T/systemctl.log" 2>/dev/null; then echo 2; else echo 1; fi ;; esac'
stub pg_restore 'echo "-- sql"'
stub curl 'out="" url=""
while [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; https://*) url="$1" ;; esac; shift; done
cp "$T/release/${url##*/}" "$out"'

# prepare <healthy: 0 or 1> : a fresh host with version 1.0.0 and a 2.0.0 release
prepare() {
  T="$work/case"
  rm -rf "$T"
  mkdir -p "$T/bin" "$T/req" "$T/out" "$T/release" "$T/build/qalaa-2.0.0-linux-$arch"
  program "$T/bin/qalaa-web" 1.0.0 1
  program "$T/build/qalaa-2.0.0-linux-$arch/qalaa-web" 2.0.0 "$1"
  tar -C "$T/build" -czf "$T/release/$asset" "qalaa-2.0.0-linux-$arch"
  sha="$(sha256sum "$T/release/$asset" | awk '{print $1}')"
  echo "$sha  $asset" >"$T/release/SHA256SUMS"
  echo bundle >"$T/release/SHA256SUMS.sigstore.json"
  echo 'QALAA_DATABASE_URL=postgres://u:p@localhost/q' >"$T/env"
  printf 'id=%s\ntag=v2.0.0\nversion=2.0.0\nasset=%s\nsha256=%s\n' "$id" "$asset" "$sha" >"$T/req/request"
}

run() {
  env T="$T" PATH="$stubs:$PATH" QALAA_UPDATE_DIR="$T/req" QALAA_UPDATE_RESULT_DIR="$T/out" \
    QALAA_ENV_FILE="$T/env" QALAA_BIN_DIR="$T/bin" sh "$script" >"$T/log" 2>&1 || true
}

# expect <case> <status> <code> <installed version>
expect() {
  for line in "status=$2" "code=$3"; do
    grep -qx "$line" "$T/out/result" || fail "$1: no $line in: $(cat "$T/out/result" "$T/log")"
  done
  [ "$("$T/bin/qalaa-web" --version)" = "qalaa-web $4" ] || fail "$1: wrong program installed"
  [ ! -e "$T/req/request" ] && [ ! -e "$T/out/active" ] || fail "$1: request or marker left behind"
}

prepare 1
run
expect success succeeded ok 2.0.0
grep -qx signature=verified "$T/out/result" || fail "success: signature not recorded"

prepare 1
echo "$(printf '0%.0s' $(seq 64))  $asset" >"$T/release/SHA256SUMS"
run
expect "checksum mismatch" failed checksum_mismatch 1.0.0

prepare 1
COSIGN_EXIT=1 run
expect "bad signature" failed signature_mismatch 1.0.0

prepare 0
run
expect "failed health check" rolled_back health_failed_rolled_back 1.0.0

prepare 1
echo 'version=../../etc' >"$T/req/request"
run
expect "malformed request" failed request_invalid 1.0.0

dumps() { find "$T/out/backups" -type f | wc -l | tr -d ' '; }
old_dumps() {
  mkdir -p "$T/out/backups"
  for d in 1 2 3; do : >"$T/out/backups/qalaa-2020010${d}T000000Z-before-1.0.0.dump"; done
}

prepare 1
old_dumps
QALAA_UPDATE_KEEP=2 run
[ "$(dumps)" = 2 ] || fail "prune: $(dumps) dumps left, wanted 2"
[ -e "$T/out/backups/qalaa-20200103T000000Z-before-1.0.0.dump" ] || fail "prune: removed a newer dump"

prepare 0
old_dumps
QALAA_UPDATE_KEEP=1 run
[ "$(dumps)" = 4 ] || fail "prune: dumps were removed after a failed update"

echo "self-update-test: ok"
