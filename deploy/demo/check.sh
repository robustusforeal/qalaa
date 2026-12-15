#!/bin/sh
# Asserts that a running demo is read-only. Usage: deploy/demo/check.sh https://demo.example.com
# Needs only curl. Sends no credentials.
set -eu

base="${1:?usage: check.sh BASE_URL}"
base="${base%/}"
fail=0

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@"; }
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok    $1 ($3)"; else echo "FAIL  $1: expected $2, got $3"; fail=1; fi
}

check "GET /login" 200 "$(code "$base/login")"
check "POST /servers" 403 "$(code -X POST -d 'name=x' "$base/servers")"
check "GET /servers/key" 403 "$(code "$base/servers/key")"
check "DELETE /servers/1" 403 "$(code -X DELETE "$base/servers/1")"

if curl -s --max-time 15 "$base/login" | grep -q "You're looking at a demo"; then
  echo "ok    banner present"
else
  echo "FAIL  banner text missing on /login"; fail=1
fi

exit "$fail"
