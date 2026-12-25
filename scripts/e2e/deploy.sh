#!/bin/sh
# A real deploy, end to end: Postgres, a throwaway "server" (Docker in Docker with sshd) and
# the panel built from this checkout. Signs in, adds the server, creates the whoami app,
# attaches a domain, deploys, and checks what is on the server afterwards. See
# docs/development.md.
#
#   scripts/e2e/deploy.sh
#
# Needs Linux with Docker (privileged containers), cargo, curl, python3 and openssl, and
# root or passwordless sudo: one line is added to /etc/hosts and removed again.
#   E2E_HEALTH_PATH   health path of the app (default /health); /echo makes the deploy fail
#   E2E_TARGET_IMAGE  a prebuilt server image instead of building the one below
set -eu

cd "$(dirname "$0")/../.."

health="${E2E_HEALTH_PATH:-/health}"
postgres_image="postgres:16"
dind_image="docker:29-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c"
# traefik/whoami v1.12.0, the tag of the built-in template.
digest="sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44"
domain="app.qalaa-e2e.test"
id="qalaa-e2e-$$"
pg="$id-postgres"
target="$id-target"
panel="http://127.0.0.1:${E2E_PANEL_PORT:-3900}"
work="$(mktemp -d)"
panel_pid=""
hosts_added=""
passed=""

as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }

cleanup() {
  status=$?
  if [ -z "$passed" ]; then
    echo "::error title=End to end deploy::failed, logs follow"
    echo "--- panel log ---"
    sed 's/setup token -> .*/setup token -> [redacted]/' "$work/panel.log" 2>/dev/null || true
    echo "--- app page: deploy history ---"
    sed -n 's/.*Deploy history<\/h2>//p' "$work/page" 2>/dev/null || true
    echo "--- docker logs $pg ---"
    docker logs "$pg" 2>&1 || true
    echo "--- docker logs $target ---"
    docker logs "$target" 2>&1 || true
    echo "--- containers on the server ---"
    docker exec "$target" docker ps -a 2>&1 || true
    [ "$status" != 0 ] || status=1
  fi
  if [ -n "$panel_pid" ]; then kill "$panel_pid" 2>/dev/null || true; fi
  docker rm -f -v "$pg" "$target" >/dev/null 2>&1 || true
  if [ -n "$hosts_added" ]; then
    grep -v "[[:space:]]$domain\$" /etc/hosts > "$work/hosts" || true
    as_root cp "$work/hosts" /etc/hosts || true
  fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $1"
  exit 1
}

# Retries a command once a second for at most $1 seconds.
wait_for() {
  secs="$1"
  what="$2"
  shift 2
  n=0
  until "$@" >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -le "$secs" ] || fail "$what did not happen within $secs s"
    sleep 1
  done
}

step() { echo "== $1"; }

step "build the panel"
cargo build --locked -p qalaa-web
panel_bin="${CARGO_TARGET_DIR:-target}/debug/qalaa-web"

step "start Postgres"
db_password="$(openssl rand -hex 16)"
POSTGRES_PASSWORD="$db_password" docker run -d --name "$pg" -e POSTGRES_PASSWORD \
  -p 127.0.0.1::5432 "$postgres_image" >/dev/null
# -h: the server that initdb runs first listens on the socket only.
wait_for 60 "Postgres start" docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres
db_port="$(docker port "$pg" 5432/tcp | sed -n '1s/.*://p')"

step "start the server (Docker in Docker with sshd)"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
image="${E2E_TARGET_IMAGE:-}"
if [ -z "$image" ]; then
  image="qalaa-e2e-target"
  printf 'FROM %s\nRUN apk add --no-cache openssh-server curl\n' "$dind_image" |
    docker build -q -t "$image" - >/dev/null
fi
# DOCKER_TLS_CERTDIR is empty and dockerd is named, so it listens on its socket only.
# The mirror keeps Docker Hub's anonymous pull limit (429 on shared runners) out of the test.
docker run -d --privileged --name "$target" -e DOCKER_TLS_CERTDIR= --entrypoint sh "$image" \
  -c 'ssh-keygen -A && /usr/sbin/sshd -E /var/log/sshd.log && exec dockerd-entrypoint.sh dockerd --registry-mirror=https://mirror.gcr.io' >/dev/null
wait_for 60 "the Docker daemon on the server" docker exec "$target" docker info
docker exec -i "$target" sh -c 'mkdir -p -m 700 /root/.ssh && cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys' < "$work/key.pub"
ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$target")"

# The panel routes a domain only once it resolves to the server.
echo "$ip $domain" | as_root tee -a /etc/hosts >/dev/null
hosts_added=1

step "start the panel"
QALAA_DATABASE_URL="postgres://postgres:$db_password@127.0.0.1:$db_port/postgres" \
  QALAA_SECRET_KEY="$(openssl rand -base64 32)" \
  QALAA_SSH_KEY_PATH="$work/key" \
  QALAA_BIND="${panel#http://}" \
  QALAA_COOKIE_SECURE=false \
  "$panel_bin" > "$work/panel.log" 2>&1 &
panel_pid=$!
wait_for 60 "the panel start" curl -fsS "$panel/healthz"

# A tiny browser: cookie jar, the CSRF token of the last page, the last answer in $work/page.
csrf=""
code=""
location=""
request() { # path, then curl arguments
  path="$1"
  shift
  out="$(curl -sS --max-time 90 -b "$work/jar" -c "$work/jar" -H 'Accept-Language: en' \
    -o "$work/page" -w '%{http_code} %{redirect_url}' "$@" "$panel$path")"
  code="${out%% *}"
  location="${out#* }"
  token="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$work/page" | head -n 1)"
  if [ -n "$token" ]; then csrf="$token"; fi
}
get() {
  request "$1"
  [ "$code" = 200 ] || fail "GET $1 answered $code"
}
post() { # path, expected status, name=value...
  path="$1"
  want="$2"
  shift 2
  set -- "csrf=$csrf" "$@"
  # The list of the loop is fixed when it starts: each turn swaps one pair for curl arguments.
  for pair in "$@"; do
    shift
    set -- "$@" --data-urlencode "$pair"
  done
  request "$path" "$@"
  [ "$code" = "$want" ] || fail "POST $path answered $code, not $want"
}

step "first run: create the owner and the second factor"
setup_token="$(sed -n 's/.*one-time setup token -> \([^ ]*\).*/\1/p' "$work/panel.log" | tr -d '\033' | head -n 1)"
[ -n "$setup_token" ] || fail "no setup token in the panel log"
password="$(openssl rand -base64 24)"
get /setup
post /setup 303 "token=$setup_token" "username=e2e" "password=$password" "confirm=$password"
get /2fa/enrol
secret="$(grep -oE '[A-Z2-7]{32}' "$work/page" | head -n 1)"
[ -n "$secret" ] || fail "no authenticator secret on the enrol page"
totp="$(SECRET="$secret" python3 -c '
import base64, hashlib, hmac, os, struct, time
h = hmac.new(base64.b32decode(os.environ["SECRET"]), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))
')"
post /2fa/enrol 200 "code=$totp"

step "add the server"
get /servers/new
post /servers/new 200 "name=e2e" "host=$ip" "port=22" "user=root" "key_path=$work/key"
fingerprint="$(sed -n 's/.*name="fingerprint" value="\([^"]*\)".*/\1/p' "$work/page" | head -n 1)"
[ -n "$fingerprint" ] || fail "no host key fingerprint to confirm"
expected="$(docker exec "$target" sh -c 'for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done')"
case "$expected" in
  *"$fingerprint"*) ;;
  *) fail "the panel saw host key $fingerprint, the server has: $expected" ;;
esac
post /servers/confirm 303 "name=e2e" "host=$ip" "port=22" "user=root" "key_path=$work/key" \
  "fingerprint=$fingerprint"

step "create the app from the whoami template"
get "/apps/new?template=whoami"
server="$(grep -oE '<option value="[0-9a-f-]{36}"' "$work/page" | head -n 1 | cut -d '"' -f 2)"
[ -n "$server" ] || fail "the server is not offered on the new app form"
post /apps/new 303 "name=whoami" "server=$server" "repo=traefik/whoami" "digest=$digest" \
  "port=80" "health=$health" "env=" "template=whoami"
app="${location#"$panel"}"
app="${app%%\?*}" # drop ?done=..., which only picks the status line
case "$app" in
  /apps/*) ;;
  *) fail "creating the app redirected to '$location'" ;;
esac

step "attach the domain"
get "$app"
post "$app/domains" 303 "host=$domain"

step "deploy"
get "$app"
post "$app/deploy" 303 "digest=$digest" "key=$(openssl rand -hex 16)"
short="$(printf %.19s "$digest")"
n=0
while :; do
  get "$app"
  grep -qF "<td class=\"mono\">$short</td><td>Succeeded" "$work/page" && break
  if grep -qF "<td class=\"mono\">$short</td><td>Failed" "$work/page"; then
    fail "the deployment failed"
  fi
  n=$((n + 1))
  [ "$n" -le 180 ] || fail "the deployment did not finish within 6 minutes"
  sleep 2
done
echo "ok: the deployment succeeded and the app page shows $short"

container="$(docker exec "$target" docker ps --filter label=qalaa.managed=true --format '{{.Names}}')"
[ -n "$container" ] || fail "no running app container on the server"
docker exec "$target" docker run --rm --network qalaa busybox:1.37 \
  wget -q -T 10 -O /dev/null "http://$container$health" ||
  fail "$container does not answer $health from another container on the qalaa network"
echo "ok: $container answers $health on the qalaa network"

routes="$(docker exec "$target" cat /root/.qalaa/proxy/routes.json)"
case "$routes" in
  *"\"host\":\"$domain\",\"upstream\":\"$container:80\""*) ;;
  *) fail "routes.json does not point $domain at $container: $routes" ;;
esac
echo "ok: routes.json points $domain at $container"

passed=1
