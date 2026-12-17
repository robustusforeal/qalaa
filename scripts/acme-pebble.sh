#!/bin/sh
# Runs the real qalaa-proxy ACME loop against a local test CA (Pebble) and checks what it
# leaves behind. CI starts Pebble and its test DNS first (the acme-pebble job in
# .github/workflows/ci.yml); this script only needs them listening on this machine.
#
#   scripts/acme-pebble.sh PROXY_BINARY CA_ROOT_PEM
#
# Everything is bounded: the certificate must arrive within 120 s, the served certificate
# within 30 s, and the "renews nothing" check waits one more pass of the loop (30 s) plus a margin.
set -eu

bin="${1:?usage: acme-pebble.sh PROXY_BINARY CA_ROOT_PEM}"
root="${2:?usage: acme-pebble.sh PROXY_BINARY CA_ROOT_PEM}"
host="acme-ci.example.com"
https="127.0.0.1:8443"

work="$(mktemp -d)"
dir="$work/proxy"
log="$work/proxy.log"
mkdir -p "$dir"
pid=""

fail() {
  echo "::error title=ACME against Pebble::$1"
  echo "--- proxy log ---"
  cat "$log" 2>/dev/null || true
  echo "--- status file ---"
  cat "$dir/status.json" 2>/dev/null || true
  exit 1
}

cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

# Polls `cmd` once a second for at most `secs`. `cmd` is one of our own function names.
wait_for() {
  what="$1"; secs="$2"; cmd="$3"
  n=0
  while ! "$cmd"; do
    n=$((n + 1))
    [ "$n" -le "$secs" ] || fail "$what did not happen within $secs s"
    sleep 1
  done
}

printf '{"version":1,"routes":[{"host":"%s","upstream":"app:8080"}]}\n' "$host" > "$dir/routes.json"

# Pebble asks the HTTP-01 answer on port 5002, and its test DNS points every name here.
QALAA_PROXY_DIR="$dir" \
QALAA_PROXY_HTTP="127.0.0.1:5002" \
QALAA_PROXY_HTTPS="$https" \
QALAA_ACME_DIRECTORY="https://localhost:14000/dir" \
QALAA_ACME_CA_ROOT="$root" \
QALAA_ACME_TOS_AGREED=1 \
  "$bin" > "$log" 2>&1 &
pid=$!

status_valid() {
  jq -e --arg h "$host" \
    '.certs[] | select(.host == $h and .state == "valid" and .expires_at != null and .issued_at != null)' \
    "$dir/status.json" > /dev/null 2>&1
}

served_matches_file() {
  served="$(echo | timeout 5 openssl s_client -connect "$https" -servername "$host" 2> /dev/null \
    | openssl x509 -noout -fingerprint -sha256 2> /dev/null || true)"
  stored="$(openssl x509 -in "$dir/certs/$host/fullchain.pem" -noout -fingerprint -sha256)"
  [ -n "$served" ] && [ "$served" = "$stored" ]
}

stored_count() {
  grep -c "certificate stored for $host" "$log" || true
}

wait_for "the status file reporting $host valid with an expiry" 120 status_valid

[ -s "$dir/certs/$host/fullchain.pem" ] || fail "certs/$host/fullchain.pem is missing"
mode="$(stat -c %a "$dir/certs/$host/privkey.pem")"
[ "$mode" = "600" ] || fail "privkey.pem has mode $mode, not 600"

wait_for "the HTTPS listener serving the new certificate for SNI $host" 30 served_matches_file

[ "$(stored_count)" = "1" ] || fail "expected one issued certificate, got $(stored_count)"
before="$(sha256sum "$dir/certs/$host/fullchain.pem")"

# The loop wakes every 30 s and rewrites the status file on each pass. Wait for that rewrite as
# proof that a second pass ran, then check that it ordered nothing.
status_stamp() { stat -c %y "$dir/status.json"; }
first_stamp="$(status_stamp)"
# A pass writes the file twice when it orders (pending, then the result), so a new stamp alone
# can be the mid-pass write: also require the host to be valid again.
second_pass_ran() { [ "$(status_stamp)" != "$first_stamp" ] && status_valid; }
wait_for "a second pass rewriting the status file" 90 second_pass_ran
after="$(sha256sum "$dir/certs/$host/fullchain.pem")"
[ "$before" = "$after" ] || fail "the certificate was replaced on the second pass"
[ "$(stored_count)" = "1" ] || fail "a second pass ordered another certificate"
status_valid || fail "the status is no longer valid after the second pass"

echo "ACME against Pebble: issued once, served by SNI, key mode 600, nothing renewed on the next pass."
