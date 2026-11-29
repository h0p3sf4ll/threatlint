#!/usr/bin/env bash
# Update the app.threatlint.dev gateway VPS to a reviewed release, keeping Node.js patched and npm bundled.
#
# Usage (as root on the VPS, from the existing checkout):
#   git -C /opt/threatlint/current fetch origin main
#   bash <(git -C /opt/threatlint/current show <commit>:scripts/update-app-server.sh) <commit>
#
# What it does, in order (stops at the first failure; rolls the app back if the new release fails):
#   1. Preflight: root, clean checkout, release commit exists on origin/main; reads the profile image,
#      mode and namespace the service is configured with in /etc/threatlint-web/web.env.
#   2. Node.js: installs the latest official Node 22 LTS into /usr/local if the current one is older than
#      22.23.4 (Node2Shell, CVE-2026-111497). The tarball is verified against nodejs.org's
#      SHASUMS256.txt. The service's PATH puts /usr/local/bin first.
#   3. npm: makes the global npm the version bundled with that Node release (nodejs.org's release index).
#   4. App: stops threatlint-web, removes the namespace's profile containers (their volumes, i.e. saved
#      profile data, are kept), checks out the release, `npm ci --omit=dev`, builds the profile image as
#      threatlint-profile:<release> (labelled with the release), points THREATLINT_PROFILE_IMAGE in
#      web.env at it (backing web.env up first), starts the service, checks /healthz and that the image's
#      Workbench page contains the release's *-Shell exposure entry.
#   5. On failure after step 4 starts: restores the previous commit, dependencies and web.env,
#      removes profile containers again and restarts.
#   6. After success: removes old threatlint-profile images, keeping the new release image and one version
#      back (the previous web.env image) so a revert stays possible.
# Only THREATLINT_PROFILE_IMAGE in web.env is changed. Gateway state, Docker volumes, nginx and certificates
# are not touched.
set -Eeuo pipefail

RELEASE="${1:?usage: update-app-server.sh <release-commit-sha>}"
APP=/opt/threatlint/current
SERVICE=threatlint-web
ENV_FILE=/etc/threatlint-web/web.env
NODE_MIN=22.23.4
HEALTH_URL=http://127.0.0.1:3000/healthz
SYS_PATH=/usr/local/bin:/usr/bin:/bin

log() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
env_value() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1 | tr -d "\"'"; }

# ─── 1. Preflight ────────────────────────────────────────────────────────────
log "Preflight"
[ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"
[[ "$RELEASE" =~ ^[0-9a-f]{40}$ ]] || die "pass the full 40-character release commit"
[ -r "$ENV_FILE" ] || die "$ENV_FILE not found"
git -C "$APP" rev-parse --git-dir >/dev/null || die "$APP is not a git checkout"
git config --global --get-all safe.directory | grep -qx "$APP" || git config --global --add safe.directory "$APP"
[ -z "$(git -C "$APP" status --porcelain --untracked-files=no)" ] || die "$APP has local changes; inspect them first"
git -C "$APP" fetch --quiet origin main
git -C "$APP" merge-base --is-ancestor "$RELEASE" origin/main || die "$RELEASE is not on origin/main"
systemctl cat "$SERVICE" >/dev/null || die "service $SERVICE not found"
PREVIOUS="$(git -C "$APP" rev-parse HEAD)"
PROFILE_MODE="$(env_value THREATLINT_PROFILE_MODE)"
NAMESPACE="$(env_value THREATLINT_PROFILE_NAMESPACE)"
PREVIOUS_IMAGE="$(env_value THREATLINT_PROFILE_IMAGE)"
NEW_IMAGE="threatlint-profile:$RELEASE"
[ "${PROFILE_MODE:-docker}" = docker ] || die "THREATLINT_PROFILE_MODE is '$PROFILE_MODE'; this script handles docker mode"
[[ "${NAMESPACE:-}" =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]] || die "THREATLINT_PROFILE_NAMESPACE is missing or invalid"
echo "current release: $PREVIOUS"
echo "target release:  $RELEASE"
echo "profile image:   ${PREVIOUS_IMAGE:-unset} -> $NEW_IMAGE"
echo "namespace:       $NAMESPACE"

# ─── 2. Node.js ──────────────────────────────────────────────────────────────
CURRENT_NODE="$(PATH=$SYS_PATH node -v 2>/dev/null | sed 's/^v//' || true)"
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
NODE_NOW="$(PATH=$SYS_PATH node -v | sed 's/^v//')"
version_ge "$NODE_NOW" "$NODE_MIN" || die "node $NODE_NOW is still older than $NODE_MIN in the service PATH"
echo "node: v$NODE_NOW"

# ─── 3. npm ──────────────────────────────────────────────────────────────────
# npm is the version bundled with the installed Node release (recorded in nodejs.org's release index). This
# also returns a server that an earlier version of this script moved to npm 12 to the bundled npm.
NPM_VERSION="$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c 'import json,sys; print(next(r["npm"] for r in json.load(sys.stdin) if r["version"] == sys.argv[1]))' "v$NODE_NOW")"
[[ "$NPM_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not find the npm version bundled with node v$NODE_NOW"
if [ "$(PATH=$SYS_PATH npm -v)" != "$NPM_VERSION" ]; then
  log "Installing npm $NPM_VERSION (bundled with node v$NODE_NOW), replacing npm $(PATH=$SYS_PATH npm -v)"
  PATH=$SYS_PATH npm install -g --no-audit --no-fund "npm@$NPM_VERSION" >/dev/null
  hash -r
fi
[ "$(PATH=$SYS_PATH npm -v)" = "$NPM_VERSION" ] || die "npm is not $NPM_VERSION"
echo "npm: $NPM_VERSION"

# ─── 4. App release ──────────────────────────────────────────────────────────
ENV_BACKUP="$ENV_FILE.bak-$(date -u +%Y%m%dT%H%M%SZ)"

set_profile_image() {
  local image="$1"
  if grep -q '^THREATLINT_PROFILE_IMAGE=' "$ENV_FILE"; then
    sed -i "s|^THREATLINT_PROFILE_IMAGE=.*|THREATLINT_PROFILE_IMAGE=$image|" "$ENV_FILE"
  else
    printf 'THREATLINT_PROFILE_IMAGE=%s\n' "$image" >> "$ENV_FILE"
  fi
  [ "$(env_value THREATLINT_PROFILE_IMAGE)" = "$image" ] || return 1
}
# Profile containers serve the Workbench UI from the image they started with, so remove the
# namespace's containers; their named volumes (saved profile data) are kept.
remove_profile_containers() {
  local ids
  ids="$(docker ps -aq --filter "name=^threatlint-$NAMESPACE-")"
  if [ -n "$ids" ]; then
    echo "removing $(printf '%s\n' "$ids" | wc -l) profile container(s)"
    # shellcheck disable=SC2086
    docker rm -f $ids >/dev/null
  fi
}
deploy() {
  local label
  git -C "$APP" checkout --quiet --detach "$RELEASE"
  PATH=$SYS_PATH npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund
  docker build -f "$APP/Dockerfile.web" --label "dev.threatlint.release=$RELEASE" -t "$NEW_IMAGE" "$APP"
  label="$(docker image inspect "$NEW_IMAGE" --format '{{ index .Config.Labels "dev.threatlint.release" }}')"
  if [ "$label" != "$RELEASE" ]; then
    echo "image $NEW_IMAGE is labelled '$label', not $RELEASE"
    return 1
  fi
  set_profile_image "$NEW_IMAGE"
}
# Keep the new release image and one version back (the previous web.env image, the rollback target);
# remove every other threatlint-profile image. Images still used by a container are skipped.
prune_old_images() {
  local new_id prev_id ref id
  new_id="$(docker image inspect --format '{{.Id}}' "$NEW_IMAGE")"
  prev_id="$(docker image inspect --format '{{.Id}}' "${PREVIOUS_IMAGE:-none}" 2>/dev/null || true)"
  if [ -z "$prev_id" ] || [ "$prev_id" = "$new_id" ]; then
    # No usable previous image: keep the newest other build instead (docker lists newest first).
    prev_id="$(docker images threatlint-profile --no-trunc --format '{{.ID}}' | grep -vx "$new_id" | head -n1 || true)"
  fi
  log "Removing old profile images (keeping ${NEW_IMAGE##*:} and one version back)"
  docker images threatlint-profile --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' | while read -r ref id; do
    if [ "$id" = "$new_id" ] || [ "$id" = "$prev_id" ]; then continue; fi
    case "$ref" in *:'<none>') ref="$id" ;; esac
    if docker image rm "$ref" >/dev/null 2>&1; then echo "removed $ref"; else echo "kept $ref (in use or shared)"; fi
  done
  docker images threatlint-profile --format 'kept: {{.Repository}}:{{.Tag}} ({{.CreatedSince}})'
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
  trap - ERR
  log "Rolling back to $PREVIOUS (image ${PREVIOUS_IMAGE:-unset})"
  systemctl stop "$SERVICE"
  cp -p "$ENV_BACKUP" "$ENV_FILE"
  git -C "$APP" checkout --quiet --detach "$PREVIOUS"
  PATH=$SYS_PATH npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund
  remove_profile_containers
  systemctl start "$SERVICE"
  if healthy; then echo "Rolled back: $PREVIOUS is serving and healthy."; else echo "Rollback is NOT healthy; check: journalctl -u $SERVICE -n 100"; fi
  exit 1
}

log "Backing up $ENV_FILE to $ENV_BACKUP"
cp -p "$ENV_FILE" "$ENV_BACKUP"
log "Stopping $SERVICE (active Workbench sessions close; profiles and volumes are kept)"
systemctl stop "$SERVICE"
trap rollback ERR
remove_profile_containers
deploy
log "Starting $SERVICE"
systemctl start "$SERVICE"
healthy || { echo "Health check failed for $RELEASE"; rollback; }
UI_CHECK="$(docker run --rm --entrypoint grep "$NEW_IMAGE" -c 'data-view="twoshell"' /app/web/public/index.html || true)"
[ "${UI_CHECK:-0}" -ge 1 ] || { echo "The Workbench page in $NEW_IMAGE has no *-Shell exposure entry"; rollback; }
trap - ERR
prune_old_images || echo "Image cleanup did not complete; the release is deployed. Re-run cleanup later."

log "Done"
echo "release: $(git -C "$APP" rev-parse --short HEAD) (was ${PREVIOUS:0:7})"
echo "profile image: $(env_value THREATLINT_PROFILE_IMAGE) (was ${PREVIOUS_IMAGE:-unset}); web.env backup: $ENV_BACKUP"
echo "node $(PATH=$SYS_PATH node -v), npm $(PATH=$SYS_PATH npm -v)"
echo "Workbench page has the *-Shell exposure entry: yes"
systemctl --no-pager --lines=0 status "$SERVICE" | head -n 3
curl -fsS --header 'Host: app.threatlint.dev' "$HEALTH_URL"; echo
echo "Profile containers start on each user's next visit, from $NEW_IMAGE."
