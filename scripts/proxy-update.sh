#!/bin/sh
# Update (or first start) qalaa-proxy on an app server without refusing connections.
# Run it as the user that owns ~/.qalaa/proxy:  sh scripts/proxy-update.sh <image>
# Restart both containers in order (never restart qalaa-proxy-net alone):  sh scripts/proxy-update.sh --restart
#
# A holder container (qalaa-proxy-net) owns the network namespace and the published ports 80/443.
# The proxy joins it, so a new proxy can take the listening sockets over from the old one
# (Pingora SIGQUIT upgrade) while the ports never close.
set -eu

ARG="${1:?usage: proxy-update.sh <image> | --restart}"
DIR="$HOME/.qalaa/proxy"
ENV_FILE="$HOME/.qalaa/proxy.env"
# distroless proxy images have no sleep, so the holder is a pause image
HOLDER_IMAGE="${QALAA_HOLDER_IMAGE:-registry.k8s.io/pause:3.10}"

exists() { docker inspect "$1" >/dev/null 2>&1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || echo false)" = true ]; }
# waits up to 30 s for: running <name> == $2 (true/false)
wait_running() {
  i=0
  while [ "$i" -lt 30 ]; do
    if running "$1"; then [ "$2" = true ] && return 0; else [ "$2" = false ] && return 0; fi
    i=$((i + 1)); sleep 1
  done
  return 1
}

# pulls only an image that is not present locally (a local-only image must not fail the run)
ensure_image() { docker image inspect "$1" >/dev/null 2>&1 || docker pull "$1"; }

# The proxy joins the holder's network namespace, so restarting the holder alone leaves the proxy
# attached to a dead namespace. Restart them together, holder first.
if [ "$ARG" = "--restart" ]; then
  if ! exists qalaa-proxy-net || ! exists qalaa-proxy; then
    echo "qalaa-proxy-net or qalaa-proxy is missing, nothing to restart" >&2
    exit 1
  fi
  docker restart qalaa-proxy-net >/dev/null
  wait_running qalaa-proxy-net true || { echo "holder did not start" >&2; exit 1; }
  docker restart qalaa-proxy >/dev/null
  wait_running qalaa-proxy true || { echo "proxy did not start, check: docker logs qalaa-proxy" >&2; exit 1; }
  echo "Restarted qalaa-proxy-net and qalaa-proxy."
  exit 0
fi
IMAGE="$ARG"

start_proxy() { # $@ = extra docker run args
  if [ -f "$ENV_FILE" ]; then set -- --env-file "$ENV_FILE" "$@"; fi
  docker run -d --name qalaa-proxy --restart unless-stopped \
    --network container:qalaa-proxy-net --user "$(id -u):$(id -g)" \
    -v "$DIR:/var/lib/qalaa-proxy" "$@" "$IMAGE"
}

mkdir -p "$DIR"
docker network inspect qalaa >/dev/null 2>&1 || docker network create qalaa >/dev/null
ensure_image "$IMAGE"

if ! exists qalaa-proxy-net; then
  echo "First run: the old proxy is replaced once, expect a cut of a few seconds."
  if exists qalaa-proxy; then
    docker rename qalaa-proxy qalaa-proxy-old
    docker kill -s INT qalaa-proxy-old >/dev/null
    wait_running qalaa-proxy-old false || { echo "old proxy did not stop" >&2; exit 1; }
  fi
  ensure_image "$HOLDER_IMAGE"
  docker run -d --name qalaa-proxy-net --restart unless-stopped --network qalaa \
    -p 80:80 -p 443:443 --sysctl net.ipv4.ip_unprivileged_port_start=0 "$HOLDER_IMAGE" >/dev/null
  start_proxy >/dev/null
  wait_running qalaa-proxy true || { echo "new proxy did not start" >&2; exit 1; }
  if exists qalaa-proxy-old; then docker rm qalaa-proxy-old >/dev/null; fi
  echo "Done. Next updates are zero-downtime."
  exit 0
fi

# Zero-downtime path. The marker makes QALAA_PROXY_UPGRADE one-shot (the proxy deletes it at start).
rm -f "$DIR/upgrade.sock"
touch "$DIR/upgrade.pending"
docker rename qalaa-proxy qalaa-proxy-old

rollback() {
  echo "$1; rolling back" >&2
  docker rm -f qalaa-proxy >/dev/null 2>&1 || true
  rm -f "$DIR/upgrade.pending"
  docker rename qalaa-proxy-old qalaa-proxy
  exit 1
}

start_proxy -e QALAA_PROXY_UPGRADE=1 >/dev/null || rollback "new proxy did not start"
i=0
while [ ! -S "$DIR/upgrade.sock" ]; do
  i=$((i + 1))
  if ! { [ "$i" -le 30 ] && running qalaa-proxy; }; then
    rollback "new proxy never opened upgrade.sock"
  fi
  sleep 1
done

docker kill -s QUIT qalaa-proxy-old >/dev/null
# From here the listeners are the new proxy's: no rollback, only a report.
if ! wait_running qalaa-proxy-old false || ! running qalaa-proxy; then
  echo "switch did not finish cleanly, check: docker logs qalaa-proxy" >&2
  exit 1
fi
docker rm qalaa-proxy-old >/dev/null
echo "Updated to $IMAGE without downtime."
