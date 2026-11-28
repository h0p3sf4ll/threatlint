#!/usr/bin/env bash
# Update the app.threatlint.dev gateway VPS to a reviewed release, with Node.js and npm upgrades.
#
# Usage (as root on the VPS, from the existing checkout):
#   git -C /opt/threatlint/current fetch origin main
#   bash <(git -C /opt/threatlint/current show <commit>:scripts/update-app-server.sh) <commit>
#
# What it does, in order (stops at the first failure; rolls the app back if the new release is unhealthy):
#   1. Preflight: root, clean checkout, release commit exists on origin/main.
#   2. Node.js: installs the latest official Node 22 LTS into /usr/local if the current one is older than
#      22.23.4 (Node2Shell, CVE-2026-111497, and npm 12's floor). The tarball is verified against
#      nodejs.org's SHASUMS256.txt. The service's PATH puts /usr/local/bin first.
#   3. npm: installs npm 12.2.3 globally.
#   4. App: stops threatlint-web, checks out the release, `npm ci --omit=dev`, rebuilds the profile image
#      (keeping the previous one as threatlint-profile:previous), starts the service and checks /healthz.
#   5. On failure after step 4 starts: restores the previous commit, dependencies and image, restarts.
# It never touches /etc/threatlint-web, gateway state, Docker volumes, nginx or certificates.
set -Eeuo pipefail

RELEASE="${1:?usage: update-app-server.sh <release-commit-sha>}"
APP=/opt/threatlint/current
SERVICE=threatlint-web
IMAGE=threatlint-profile:local
PREVIOUS_IMAGE=threatlint-profile:previous
NODE_MIN=22.23.4
NPM_VERSION=12.2.3
HEALTH_URL=http://127.0.0.1:3000/healthz

log() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

# ─── 1. Preflight ────────────────────────────────────────────────────────────
log "Preflight"
[ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"
[[ "$RELEASE" =~ ^[0-9a-f]{40}$ ]] || die "pass the full 40-character release commit"
git -C "$APP" rev-parse --git-dir >/dev/null || die "$APP is not a git checkout"
git config --global --get-all safe.directory | grep -qx "$APP" || git config --global --add safe.directory "$APP"
[ -z "$(git -C "$APP" status --porcelain --untracked-files=no)" ] || die "$APP has local changes; inspect them first"
git -C "$APP" fetch --quiet origin main
git -C "$APP" merge-base --is-ancestor "$RELEASE" origin/main || die "$RELEASE is not on origin/main"
PREVIOUS="$(git -C "$APP" rev-parse HEAD)"
echo "current release: $PREVIOUS"
echo "target release:  $RELEASE"
systemctl cat "$SERVICE" >/dev/null || die "service $SERVICE not found"

# ─── 2. Node.js ──────────────────────────────────────────────────────────────
CURRENT_NODE="$(PATH=/usr/local/bin:/usr/bin:/bin node -v 2>/dev/null | sed 's/^v//' || true)"
echo "node in service PATH: ${CURRENT_NODE:-none}"
if [ -z "$CURRENT_NODE" ] || ! version_ge "$CURRENT_NODE" "$NODE_MIN"; then
  log "Installing the latest official Node.js 22 LTS"
  case "$(uname -m)" in x86_64) ARCH=x64 ;; aarch64) ARCH=arm64 ;; *) die "unsupported architecture $(uname -m)" ;; esac
  VERSION="$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c 'import json,sys; print(next(r["version"] for r in json.load(sys.stdin) if r["version"].startswith("v22.") and r["lts"]))')"
  version_ge "${VERSION#v}" "$NODE_MIN" || die "latest Node 22 LTS ($VERSION) is older than $NODE_MIN"
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  TARBALL="node-$VERSION-linux-$ARCH.tar.xz"
  curl -fsSL -o "$TMP/$TARBALL" "https://nodejs.org/dist/$VERSION/$TARBALL"
  curl -fsSL -o "$TMP/SHASUMS256.txt" "https://nodejs.org/dist/$VERSION/SHASUMS256.txt"
  (cd "$TMP" && grep " $TARBALL\$" SHASUMS256.txt | sha256sum -c -) || die "Node.js checksum mismatch"
  tar -xJf "$TMP/$TARBALL" -C /usr/local --strip-components=1 --no-same-owner \
    "node-$VERSION-linux-$ARCH/bin" "node-$VERSION-linux-$ARCH/lib" "node-$VERSION-linux-$ARCH/include" "node-$VERSION-linux-$ARCH/share"
  hash -r
fi
NODE_NOW="$(PATH=/usr/local/bin:/usr/bin:/bin node -v | sed 's/^v//')"
version_ge "$NODE_NOW" "$NODE_MIN" || die "node $NODE_NOW is still older than $NODE_MIN in the service PATH"
echo "node: v$NODE_NOW"

# ─── 3. npm ──────────────────────────────────────────────────────────────────
log "Installing npm $NPM_VERSION"
PATH=/usr/local/bin:/usr/bin:/bin npm install -g --no-audit --no-fund "npm@$NPM_VERSION" >/dev/null
NPM_NOW="$(PATH=/usr/local/bin:/usr/bin:/bin npm -v)"
[ "$NPM_NOW" = "$NPM_VERSION" ] || die "npm is $NPM_NOW, expected $NPM_VERSION"
echo "npm: $NPM_NOW"

# ─── 4. App release ──────────────────────────────────────────────────────────
deploy() {
  local commit="$1"
  git -C "$APP" checkout --quiet --detach "$commit"
  PATH=/usr/local/bin:/usr/bin:/bin npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund
  docker build -f "$APP/Dockerfile.web" -t "$IMAGE" "$APP"
}
healthy() {
  local i
  for i in $(seq 1 30); do
    if curl -fsS --max-time 5 --header 'Host: app.threatlint.dev' "$HEALTH_URL" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}
rollback() {
  set +e
  log "Rolling back to $PREVIOUS"
  systemctl stop "$SERVICE"
  git -C "$APP" checkout --quiet --detach "$PREVIOUS"
  PATH=/usr/local/bin:/usr/bin:/bin npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund
  if docker image inspect "$PREVIOUS_IMAGE" >/dev/null 2>&1; then docker tag "$PREVIOUS_IMAGE" "$IMAGE"; fi
  systemctl start "$SERVICE"
  if healthy; then echo "Rolled back: $PREVIOUS is serving and healthy."; else echo "Rollback is NOT healthy; check: journalctl -u $SERVICE -n 100"; fi
  exit 1
}

log "Preparing release $RELEASE"
if docker image inspect "$IMAGE" >/dev/null 2>&1; then docker tag "$IMAGE" "$PREVIOUS_IMAGE"; fi
log "Stopping $SERVICE (active Workbench sessions close; profiles and volumes are kept)"
systemctl stop "$SERVICE"
trap rollback ERR
deploy "$RELEASE"
log "Starting $SERVICE"
systemctl start "$SERVICE"
healthy || { echo "Health check failed for $RELEASE"; rollback; }
trap - ERR

log "Done"
echo "release: $(git -C "$APP" rev-parse --short HEAD) (was ${PREVIOUS:0:7})"
echo "node $(PATH=/usr/local/bin:/usr/bin:/bin node -v), npm $(PATH=/usr/local/bin:/usr/bin:/bin npm -v)"
systemctl --no-pager --lines=0 status "$SERVICE" | head -n 3
curl -fsS --header 'Host: app.threatlint.dev' "$HEALTH_URL"; echo
