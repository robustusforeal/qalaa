#!/bin/sh
# Qalaa installer for Linux (x86_64 and aarch64) with systemd.
#
#   curl -fsSL https://raw.githubusercontent.com/robustusforeal/qalaa/main/install.sh | sudo sh
#
# What it does:
#   1. downloads the release tarball, SHA256SUMS and the Sigstore bundle from GitHub Releases
#   2. verifies the checksum (always) and the signature (when cosign is installed)
#   3. installs qalaa-web and qalaa-proxy into $QALAA_INSTALL_DIR (default /usr/local/bin)
#   4. creates the `qalaa` system user, /var/lib/qalaa and /etc/qalaa
#   5. creates /etc/qalaa/qalaa.env (mode 600) with a fresh QALAA_SECRET_KEY, only when
#      no key exists yet (also not as QALAA_SECRET_KEY_FILE or in the unit) and this is
#      not an upgrade. An existing key is never touched or printed.
#   6. installs and enables the systemd unit, but does not start it: the database URL
#      must be set first.
#
# Optional environment:
#   QALAA_VERSION          release tag to install, such as v0.1.0 (default: latest release)
#   QALAA_INSTALL_DIR      where the binaries go (default /usr/local/bin)
#   QALAA_REQUIRE_COSIGN   set to 1 to fail when cosign is missing instead of skipping
#
# Safe to run again: it upgrades the binaries and rewrites the unit file, and leaves the
# env file, the key and the data alone.

set -eu

REPO="robustusforeal/qalaa"
INSTALL_DIR="${QALAA_INSTALL_DIR:-/usr/local/bin}"
ENV_DIR="/etc/qalaa"
ENV_FILE="$ENV_DIR/qalaa.env"
STATE_DIR="/var/lib/qalaa"
UNIT_FILE="/etc/systemd/system/qalaa.service"
SVC_USER="qalaa"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Qalaa installer for Linux (x86_64 and aarch64) with systemd.

It downloads the latest release, checks its SHA256 and, when cosign is
present, its signature, then installs qalaa-web and qalaa-proxy, creates
the qalaa system user and the systemd unit. It does not start the unit.

Usage:
  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo sh
  sudo sh install.sh

Options:
  -h, --help   print this text and exit 0

Optional environment:
  QALAA_VERSION          release tag to install, such as v0.1.0 (default: latest release)
  QALAA_INSTALL_DIR      where the binaries go (default $INSTALL_DIR)
  QALAA_REQUIRE_COSIGN   set to 1 to fail when cosign is missing instead of skipping

Safe to run again: it upgrades the binaries and rewrites the unit file, and
leaves the env file, the key and the data alone. QALAA_DATABASE_URL must be
set in $ENV_FILE before the service can start.
EOF
}

case "${1:-}" in
  -h | --help) usage; exit 0 ;;
  "") ;;
  *) printf 'error: unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
esac

[ "$(uname -s)" = "Linux" ] || die "Qalaa installs on Linux only."
[ "$(id -u)" -eq 0 ] || die "run as root, for example: curl -fsSL <url> | sudo sh"

case "$(uname -m)" in
  x86_64 | amd64) ARCH="x86_64" ;;
  aarch64 | arm64) ARCH="aarch64" ;;
  *) die "unsupported CPU architecture: $(uname -m) (x86_64 and aarch64 are built)" ;;
esac

for tool in curl tar sha256sum base64 awk install; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

# Resolve the version. /releases/latest redirects to /releases/tag/<tag>.
VERSION="${QALAA_VERSION:-}"
if [ -z "$VERSION" ]; then
  final="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" \
    || die "could not reach GitHub to find the latest release"
  case "$final" in
    */releases/tag/*) VERSION="${final##*/}" ;;
    *)
      # /releases/latest sends us to the release list when only a pre-release exists, so ask
      # the API for the newest one. Unauthenticated calls are limited to 60 an hour per
      # address, which is plenty for an installer.
      json="$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1")" \
        || die "could not reach GitHub to find the latest release"
      VERSION="$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
      ;;
  esac
fi
case "$VERSION" in
  v[0-9]*) ;;
  *) die "could not determine a release tag (got '$VERSION'); is there a published release? Set QALAA_VERSION=vX.Y.Z" ;;
esac
case "$VERSION" in
  *[!A-Za-z0-9._+-]*) die "invalid version string" ;;
esac

NUM="${VERSION#v}"
TARBALL="qalaa-$NUM-linux-$ARCH.tar.gz"
BASE="https://github.com/$REPO/releases/download/$VERSION"

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

say "Installing Qalaa $VERSION for linux/$ARCH"
curl -fsSL -o "$TMP/$TARBALL" "$BASE/$TARBALL" || die "download failed: $BASE/$TARBALL"
curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS" || die "download failed: $BASE/SHA256SUMS"

# Signature: needs cosign and the bundle. The checksum alone proves the file matches the
# list, the signature proves the list was produced by this repository's release workflow.
if command -v cosign >/dev/null 2>&1; then
  curl -fsSL -o "$TMP/SHA256SUMS.sigstore.json" "$BASE/SHA256SUMS.sigstore.json" \
    || die "download failed: $BASE/SHA256SUMS.sigstore.json"
  cosign verify-blob \
    --bundle "$TMP/SHA256SUMS.sigstore.json" \
    --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$VERSION" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$TMP/SHA256SUMS" >/dev/null 2>&1 \
    || die "signature check FAILED for SHA256SUMS. Nothing was installed."
  say "Signature verified with cosign."
elif [ "${QALAA_REQUIRE_COSIGN:-0}" = "1" ]; then
  die "cosign is not installed and QALAA_REQUIRE_COSIGN=1 is set."
else
  say "WARNING: cosign is not installed, so the signature was NOT checked."
  say "         Only the SHA-256 checksum is verified. See docs/release.md to verify by hand."
fi

# Checksum: pick our line out of the list, so the other files need not be present.
awk -v f="$TARBALL" '$2 == f || $2 == "*" f' "$TMP/SHA256SUMS" >"$TMP/one.sum"
[ -s "$TMP/one.sum" ] || die "$TARBALL is not listed in SHA256SUMS"
(cd "$TMP" && sha256sum -c one.sum >/dev/null 2>&1) \
  || die "checksum mismatch for $TARBALL. Nothing was installed."
say "Checksum verified."

mkdir "$TMP/x"
tar -xzf "$TMP/$TARBALL" -C "$TMP/x"
for bin in qalaa-web qalaa-proxy; do
  [ -f "$TMP/x/qalaa-$NUM-linux-$ARCH/$bin" ] || die "$bin is missing from the tarball"
done

# An earlier install left its unit, or its binary and env file. Decided before we write them.
UPGRADE=0
if [ -f "$UNIT_FILE" ] || { [ -x "$INSTALL_DIR/qalaa-web" ] && [ -f "$ENV_FILE" ]; }; then
  UPGRADE=1
fi

# Binaries: write beside the target and rename, so a running service is not corrupted.
mkdir -p "$INSTALL_DIR"
for bin in qalaa-web qalaa-proxy; do
  install -m 0755 "$TMP/x/qalaa-$NUM-linux-$ARCH/$bin" "$INSTALL_DIR/$bin.new"
  mv -f "$INSTALL_DIR/$bin.new" "$INSTALL_DIR/$bin"
done
say "Binaries installed in $INSTALL_DIR."

# System user and directories.
if ! id "$SVC_USER" >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)"
  useradd --system --home-dir "$STATE_DIR" --no-create-home --shell "$NOLOGIN" "$SVC_USER" \
    || die "could not create the $SVC_USER user"
  say "Created system user $SVC_USER."
fi
install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$STATE_DIR"
install -d -m 0750 -o root -g "$SVC_USER" "$ENV_DIR"

# Environment file. Never overwrite an existing key: every sealed secret in the database
# depends on it, and a new key would make them unreadable.
KEY_LINE='^[[:space:]]*QALAA_SECRET_KEY(_FILE)?=.+'

# Is a key already configured? Looks at the env file, the unit with its drop-ins and any
# other EnvironmentFile they name. A second key in $ENV_FILE would win over all of these.
has_key() {
  [ -f "$ENV_FILE" ] && grep -Eq "$KEY_LINE" "$ENV_FILE" && return 0
  unit="$(systemctl cat qalaa.service 2>/dev/null)" || unit=""
  printf '%s\n' "$unit" | grep -Eq '^[[:space:]]*Environment=.*QALAA_SECRET_KEY(_FILE)?=' && return 0
  for f in $(printf '%s\n' "$unit" | sed -n 's/^[[:space:]]*EnvironmentFile=-\{0,1\}//p'); do
    [ -f "$f" ] && grep -Eq "$KEY_LINE" "$f" && return 0
  done
  return 1
}

ensure_key() {
  if has_key; then
    if [ -f "$ENV_FILE" ]; then chmod 600 "$ENV_FILE"; fi
    say "A sealing key is already configured: no new key was generated."
    return 0
  fi
  if [ "$UPGRADE" -eq 1 ]; then
    say "WARNING: this is an upgrade, but no sealing key was found in $ENV_FILE or the unit."
    say "         No new key was generated, because it could not open the stored secrets."
    say "         If the panel does not start, restore the old key as QALAA_SECRET_KEY or"
    say "         QALAA_SECRET_KEY_FILE in $ENV_FILE."
    return 0
  fi
  # Decide before the redirection below creates the file. The subshell keeps umask 077
  # away from the unit file written later.
  if [ -f "$ENV_FILE" ]; then NEW_ENV=0; else NEW_ENV=1; fi
  (
  umask 077
  {
    if [ "$NEW_ENV" -eq 0 ]; then
      echo
    else
      echo "# Qalaa panel settings. Keep this file private (mode 600). Reference: docs/configuration.md"
      echo "# Required: the Postgres connection URL. It holds a password, so keep it only here."
      echo "# QALAA_DATABASE_URL=postgres://qalaa:CHANGE_ME@127.0.0.1:5432/qalaa"
      echo "# Optional, for a restricted panel role (docs/hardening.md): the URL that runs migrations."
      echo "# QALAA_MIGRATE_DATABASE_URL="
      echo "QALAA_BIND=127.0.0.1:3000"
      echo "# Set to true only when a reverse proxy in front of the panel adds X-Forwarded-For."
      echo "# QALAA_TRUST_PROXY=true"
      echo "# Sealing key for every stored secret. BACK IT UP somewhere else: without it the"
      echo "# database secrets and backups cannot be read, and it cannot be recovered."
    fi
    printf 'QALAA_SECRET_KEY='
    head -c 32 /dev/urandom | base64 | tr -d '\n'
    echo
  } >>"$ENV_FILE"
  )
  chmod 600 "$ENV_FILE"
  say "Generated a new QALAA_SECRET_KEY in $ENV_FILE (the value is not shown)."
}
ensure_key

# systemd unit: always rewritten, it is owned by the installer.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat >"$UNIT_FILE" <<EOF
[Unit]
Description=Qalaa panel
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
EnvironmentFile=$ENV_FILE
ExecStart=$INSTALL_DIR/qalaa-web
WorkingDirectory=$STATE_DIR
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
LockPersonality=true
ReadWritePaths=$STATE_DIR

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable qalaa.service >/dev/null 2>&1 || true
  if systemctl is-active --quiet qalaa.service; then
    systemctl restart qalaa.service
    say "The running qalaa service was restarted on the new version."
  fi
  SERVICE=1
else
  say "systemd was not found: no service was installed. Run $INSTALL_DIR/qalaa-web yourself."
  SERVICE=0
fi

say ""
say "Qalaa $VERSION is installed. Next steps:"
say "  1. Create a Postgres database and user (Postgres 14 or newer)."
say "  2. Edit $ENV_FILE and set QALAA_DATABASE_URL (or use QALAA_DATABASE_URL_FILE)."
say "  3. Back up QALAA_SECRET_KEY from that file to a place that is not this server."
if [ "$SERVICE" -eq 1 ]; then
  say "  4. Start it:   systemctl start qalaa     (logs: journalctl -u qalaa -f)"
fi
say "  5. The first start prints a one-time setup token in the log. Open /setup on the panel"
say "     (through a TLS reverse proxy, or an SSH tunnel to 127.0.0.1:3000) and use the"
say "     token to create the Owner account."
say "Docs: https://github.com/$REPO/blob/main/docs/install.md"
