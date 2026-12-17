#!/usr/bin/env bash
# Honeypot Orchestrator - safe update
#
#   scripts/update.sh [--no-pull] [--skip-db-backup]
#
#   --no-pull         Do not run `git pull`; rebuild from the current working tree.
#   --skip-db-backup  Continue even if the database cannot be dumped (NOT recommended).
#
# Steps: preflight -> DB/.env backup -> record current images for rollback ->
# git pull (fast-forward only) -> sync DB password -> build -> up -> health check.
# Any failure stops the update and prints rollback instructions.
set -Eeuo pipefail
umask 077

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }

DO_PULL=true
SKIP_DB_BACKUP=false
while (( $# > 0 )); do
  case "$1" in
    --no-pull) DO_PULL=false ;;
    --skip-db-backup) SKIP_DB_BACKUP=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

echo "=========================================="
echo "  Honeypot Orchestrator - Safe Update"
echo "=========================================="

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

ENV_FILE=".env"
BACKUP_DIR="$REPO_ROOT/backups"
TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
ROLLBACK_FILE="$BACKUP_DIR/rollback_$TIMESTAMP.txt"
PG_CONTAINER="honeypot-postgres"

die() { echo "ERROR: $*" >&2; exit 1; }

# Value of KEY in .env (empty if missing); surrounding quotes are stripped.
env_get() {
  local key="$1" val
  val="$(grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)"
  if [[ "$val" =~ ^\'(.*)\'$ || "$val" =~ ^\"(.*)\"$ ]]; then
    val="${BASH_REMATCH[1]}"
  fi
  printf '%s' "$val"
}

container_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]
}

print_rollback() {
  [[ -f "$ROLLBACK_FILE" ]] || return 0
  echo "" >&2
  echo "------------------------------------------" >&2
  echo " Rollback instructions (also saved to ${ROLLBACK_FILE#"$REPO_ROOT"/}):" >&2
  echo "------------------------------------------" >&2
  cat "$ROLLBACK_FILE" >&2
}

# shellcheck disable=SC2329  # invoked via trap
on_error() {
  local rc=$?
  echo "" >&2
  echo "❌ Update aborted (exit code $rc)." >&2
  print_rollback
  exit "$rc"
}
trap on_error ERR

# ---------------------------------------------------------------------------
echo "[0/6] Preflight checks..."
command -v docker >/dev/null 2>&1 || die "docker not found."
docker compose version >/dev/null 2>&1 || die "'docker compose' (v2) not available."
[[ -f "$ENV_FILE" ]] || die ".env not found. Run ./setup.sh first."
chmod 600 "$ENV_FILE"

[[ -n "$(env_get POSTGRES_PASSWORD)" ]] \
  || die "POSTGRES_PASSWORD missing in .env (required since the hardening update). Run ./setup.sh: it keeps existing values and only adds missing ones."
[[ "$(env_get POSTGRES_PASSWORD)" =~ ^[A-Za-z0-9]+$ ]] \
  || die "POSTGRES_PASSWORD must contain only letters and digits (it is embedded in the DB URL)."
[[ -n "$(env_get HONEYPOT_AUTH_PASSWORD)" ]] \
  || die "HONEYPOT_AUTH_PASSWORD missing in .env. Run ./setup.sh."
[[ -n "$(env_get HONEYPOT_DECOY_DB_PASSWORD)" ]] \
  || die "HONEYPOT_DECOY_DB_PASSWORD missing in .env (decoys now use their own append-only DB role). Run ./setup.sh: it keeps existing values and only adds missing ones."
[[ -n "$(env_get HONEYPOT_SANDBOX_TOKEN)" && -n "$(env_get DOCKER_GID)" ]] \
  || die "HONEYPOT_SANDBOX_TOKEN or DOCKER_GID missing in .env (sandbox broker). Run ./setup.sh: it keeps existing values and only adds missing ones."
[[ -s "certs/panel.crt" && -s "certs/panel.key" ]] \
  || die "Panel TLS certificate missing (certs/panel.crt, certs/panel.key). Run ./setup.sh to create a self-signed pair or copy your own."

# Mode: explicit HONEYPOT_MODE (written by setup.sh), else a *non-empty* HONEYPOT_LAN_IP.
MODE="$(env_get HONEYPOT_MODE)"
if [[ -z "$MODE" ]]; then
  if [[ -n "$(env_get HONEYPOT_LAN_IP)" ]]; then MODE="lan"; else MODE="standard"; fi
fi
case "$MODE" in
  lan)
    COMPOSE_FILE="docker-compose.lan.yml"
    WEB_CONTAINER="honeypot-web-lan"
    [[ -n "$(env_get HONEYPOT_LAN_IP)" ]] || die "HONEYPOT_MODE=lan but HONEYPOT_LAN_IP is empty in .env."
    ;;
  standard)
    COMPOSE_FILE="docker-compose.yml"
    WEB_CONTAINER="honeypot-web"
    ;;
  *) die "Invalid HONEYPOT_MODE='$MODE' in .env (expected: standard | lan)." ;;
esac
echo "  -> Mode: $MODE ($COMPOSE_FILE)"
COMPOSE=(docker compose -f "$COMPOSE_FILE")

"${COMPOSE[@]}" config -q || die "$COMPOSE_FILE does not validate with the current .env."

if $DO_PULL; then
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "Not a git checkout; use --no-pull."
  BRANCH="$(git symbolic-ref --quiet --short HEAD || true)"
  [[ -n "$BRANCH" ]] || die "Detached HEAD; check out a branch or use --no-pull."
  git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1 \
    || die "Branch '$BRANCH' has no upstream; set one (git branch -u origin/$BRANCH) or use --no-pull."
  [[ -z "$(git status --porcelain --untracked-files=no)" ]] \
    || die "Working tree has uncommitted changes to tracked files; commit/stash them or use --no-pull."
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# ---------------------------------------------------------------------------
echo "[1/6] Backing up database and .env..."
cp -p "$ENV_FILE" "$BACKUP_DIR/env_$TIMESTAMP.env"
chmod 600 "$BACKUP_DIR/env_$TIMESTAMP.env"
echo "  -> .env saved: backups/env_$TIMESTAMP.env"

DB_DUMP="$BACKUP_DIR/db_backup_$TIMESTAMP.dump"
if container_running "$PG_CONTAINER"; then
  if ! docker exec "$PG_CONTAINER" pg_dump -U honeypot -d honeypot -Fc > "$DB_DUMP"; then
    rm -f "$DB_DUMP"
    die "pg_dump failed; update stopped. Nothing has been changed."
  fi
  [[ -s "$DB_DUMP" ]] || { rm -f "$DB_DUMP"; die "pg_dump produced an empty file; update stopped."; }
  chmod 600 "$DB_DUMP"
  echo "  -> DB backup saved: backups/$(basename "$DB_DUMP") ($(du -h "$DB_DUMP" | cut -f1))"
else
  DB_DUMP=""
  if $SKIP_DB_BACKUP; then
    echo "  -> WARNING: $PG_CONTAINER is not running; continuing WITHOUT a DB backup (--skip-db-backup)."
  else
    die "$PG_CONTAINER is not running, so the DB cannot be backed up. Start the stack first, or re-run with --skip-db-backup."
  fi
fi

# ---------------------------------------------------------------------------
echo "[2/6] Recording current images for rollback..."
PREV_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
{
  echo "# Update started $TIMESTAMP, mode=$MODE, compose=$COMPOSE_FILE"
  echo "# Previous git commit: $PREV_COMMIT"
  echo ""
  echo "# 1) Return the code to the previous commit:"
  echo "git checkout $PREV_COMMIT   # or: git reset --hard $PREV_COMMIT (on your branch)"
  echo ""
  echo "# 2) Restore the previous images and restart without rebuilding:"
} > "$ROLLBACK_FILE"

TAGGED=0
while IFS= read -r svc; do
  cid="$("${COMPOSE[@]}" ps -a -q "$svc" 2>/dev/null | head -n 1 || true)"
  [[ -n "$cid" ]] || continue
  img_name="$(docker inspect -f '{{.Config.Image}}' "$cid")"
  img_id="$(docker inspect -f '{{.Image}}' "$cid")"
  rollback_tag="honeypot-rollback/${svc}:${TIMESTAMP}"
  docker tag "$img_id" "$rollback_tag"
  echo "docker tag $rollback_tag $img_name" >> "$ROLLBACK_FILE"
  echo "  -> $svc: $img_name ($img_id) tagged as $rollback_tag"
  TAGGED=$((TAGGED + 1))
done < <("${COMPOSE[@]}" config --services)
(( TAGGED > 0 )) || echo "  -> No existing containers found (fresh install?); image rollback not available."

{
  echo "docker compose -f $COMPOSE_FILE up -d --no-build --remove-orphans"
  echo ""
  if [[ -n "$DB_DUMP" ]]; then
    echo "# 3) Only if the database itself must be restored (overwrites current data):"
    echo "docker exec -i $PG_CONTAINER pg_restore -U honeypot -d honeypot --clean --if-exists < backups/$(basename "$DB_DUMP")"
  fi
  echo ""
  echo "# Old rollback tags can be removed with: docker image rm honeypot-rollback/<service>:<timestamp>"
} >> "$ROLLBACK_FILE"
chmod 600 "$ROLLBACK_FILE"
echo "  -> Rollback instructions: backups/$(basename "$ROLLBACK_FILE")"

# ---------------------------------------------------------------------------
if $DO_PULL; then
  echo "[3/6] Pulling latest code ($BRANCH, fast-forward only)..."
  git pull --ff-only || die "git pull failed; update stopped (containers untouched)."
  echo "  -> $PREV_COMMIT -> $(git rev-parse HEAD)"
  # The compose file may have changed; validate again.
  "${COMPOSE[@]}" config -q || die "Updated $COMPOSE_FILE does not validate with the current .env."
else
  echo "[3/6] Skipping git pull (--no-pull)."
fi

# ---------------------------------------------------------------------------
echo "[4/6] Syncing PostgreSQL password with .env..."
# POSTGRES_PASSWORD only takes effect when the volume is first initialised. Older
# installs used a hard-coded password, so apply the .env value to the role.
# The value is validated as [A-Za-z0-9]+ above, so it is safe to embed in SQL.
if container_running "$PG_CONTAINER"; then
  printf "ALTER USER honeypot WITH PASSWORD '%s';\n" "$(env_get POSTGRES_PASSWORD)" \
    | docker exec -i "$PG_CONTAINER" psql -q -v ON_ERROR_STOP=1 -U honeypot -d honeypot >/dev/null \
    || die "Could not update the DB password; update stopped (containers untouched)."
  echo "  -> Done."
else
  echo "  -> $PG_CONTAINER not running; skipped (new volumes use POSTGRES_PASSWORD directly)."
fi

# ---------------------------------------------------------------------------
echo "[5/6] Building images and restarting containers ($COMPOSE_FILE)..."
"${COMPOSE[@]}" build
"${COMPOSE[@]}" up -d --remove-orphans

# ---------------------------------------------------------------------------
echo "[6/6] Health check (up to 60s)..."
# The Web API port is not published to the host, so probe it from inside the container.
for _ in $(seq 1 30); do
  if docker exec "$WEB_CONTAINER" wget -qO- http://127.0.0.1:8000/healthz 2>/dev/null | grep -q '"ok":true'; then
    trap - ERR
    echo "✅ Update completed successfully! Honeypot is active."
    echo "   Rollback instructions kept in backups/$(basename "$ROLLBACK_FILE")"
    echo "=========================================="
    exit 0
  fi
  sleep 2
done

echo "❌ Health check failed for $WEB_CONTAINER. Check: docker logs $WEB_CONTAINER" >&2
trap - ERR
print_rollback
exit 1
