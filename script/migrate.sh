#!/usr/bin/env bash
# v2node-rust — migrate an old (Go) v2node install to the Rust
# version running in Docker, keeping the exact same settings.
#
# One command on a server that already runs the old v2node:
#   wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/migrate.sh && bash migrate.sh
#
# What it does:
#   1. Finds the old install (systemd/OpenRC service `v2node`,
#      config at /etc/v2node/config.json).
#   2. Backs everything up to /opt/v2node-migration-backup-<date>.
#   3. Stops and disables the old service (files are kept).
#   4. Installs Docker + prerequisites if missing.
#   5. Starts the new node in Docker with the SAME config.json
#      (same panel, same node ID, same key).
#   6. Verifies the new node synced with the panel and is
#      listening. If verification fails, it automatically rolls
#      back: container down, old service started again.
#
# Flags:
#   --dry-run      Print what would happen, change nothing
#   --remove-old   After a successful migration, delete the old
#                  binary/unit files too (default: keep them)
#   --dir DIR      Docker install dir (default /opt/v2node-docker)
#   --image IMAGE  Image to run (default ghcr.io/hello963world/v2node-rust:latest)
#
# Env overrides (testing / unusual layouts):
#   OLD_CONFIG     Path of the old config (default /etc/v2node/config.json)
#   OLD_BIN_DIR    Old binary dir (default /usr/local/v2node)

set -euo pipefail

OLD_CONFIG="${OLD_CONFIG:-/etc/v2node/config.json}"
OLD_BIN_DIR="${OLD_BIN_DIR:-/usr/local/v2node}"
INSTALL_DIR="/opt/v2node-docker"
IMAGE="ghcr.io/hello963world/v2node-rust:latest"
DRY_RUN=0
REMOVE_OLD=0
BACKUP_DIR=""

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; else
    echo "error: run as root or install sudo" >&2; exit 1; fi
fi

info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!! \033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx \033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)    DRY_RUN=1; shift ;;
    --remove-old) REMOVE_OLD=1; shift ;;
    --dir)        INSTALL_DIR="$2"; shift 2 ;;
    --image)      IMAGE="$2"; shift 2 ;;
    -h|--help)    sed -n '2,35p' "$0"; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# ---------- detect the old install ----------
detect_old() {
  [ -f "$OLD_CONFIG" ] || die "old config not found at $OLD_CONFIG — nothing to migrate (for a fresh install use install-docker.sh)"
  command -v python3 >/dev/null 2>&1 || die "python3 is required to read the old config"
  # Print the settings we will carry over (key masked).
  python3 - "$OLD_CONFIG" <<'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
nodes = cfg.get("Nodes") or []
if not nodes:
    print("no Nodes in old config", file=sys.stderr); sys.exit(1)
for n in nodes:
    key = str(n.get("ApiKey", ""))
    masked = key[:4] + "****" if len(key) > 4 else "****"
    print(f"  node: ApiHost={n.get('ApiHost')} NodeID={n.get('NodeID')} ApiKey={masked}")
print(f"  log level: {(cfg.get('Log') or {}).get('Level')}")
PYEOF
  OLD_SVC=""
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files v2node.service >/dev/null 2>&1 \
     && systemctl list-unit-files v2node.service | grep -q v2node; then
    OLD_SVC="systemd"
  elif [ -f /etc/init.d/v2node ]; then
    OLD_SVC="openrc"
  fi
  # The old node may also run as a Docker container (e.g. part of a
  # panel stack) with /etc/v2node mounted in — detect any running
  # container that mounts the old config dir and is not ours.
  OLD_CONTAINERS=""
  if command -v docker >/dev/null 2>&1; then
    local cid mounts
    for cid in $(docker ps -q 2>/dev/null); do
      mounts=$(docker inspect --format '{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' "$cid" 2>/dev/null)
      case "$mounts" in
        *"/etc/v2node"*)
          local cname
          cname=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's|^/||')
          if [ "$cname" != "v2node" ]; then OLD_CONTAINERS="$OLD_CONTAINERS $cid"; fi
          ;;
      esac
    done
  fi
  if [ -z "$OLD_SVC" ] && [ -z "$OLD_CONTAINERS" ]; then
    warn "no v2node service/container found — will migrate the config only; stop any old process yourself"
  fi
  info "Old install detected (service: ${OLD_SVC:-none}, old containers:${OLD_CONTAINERS:- none}, config: $OLD_CONFIG)"
}

backup_old() {
  BACKUP_DIR="/opt/v2node-migration-backup-$(date +%Y%m%d-%H%M%S)"
  info "Backing up old install to $BACKUP_DIR"
  run $SUDO mkdir -p "$BACKUP_DIR"
  run $SUDO cp -a "$OLD_CONFIG" "$BACKUP_DIR/config.json"
  if [ -d "$OLD_BIN_DIR" ]; then run $SUDO cp -a "$OLD_BIN_DIR" "$BACKUP_DIR/bin"; fi
  if [ -f /etc/systemd/system/v2node.service ]; then
    run $SUDO cp -a /etc/systemd/system/v2node.service "$BACKUP_DIR/"
  fi
  if [ -f /usr/bin/v2node ]; then run $SUDO cp -a /usr/bin/v2node "$BACKUP_DIR/v2node-mgmt"; fi
}

stop_old() {
  info "Stopping the old node..."
  case "${OLD_SVC:-}" in
    systemd) run $SUDO systemctl disable --now v2node || true ;;
    openrc)  run $SUDO rc-service v2node stop || true; run $SUDO rc-update del v2node default || true ;;
    *) : ;;
  esac
  # Old node running as a Docker container: stop it and disable
  # its restart policy so it cannot come back and retake the port.
  local cid
  for cid in ${OLD_CONTAINERS:-}; do
    run $SUDO docker stop "$cid" || true
    run $SUDO docker update --restart=no "$cid" || true
  done
}

# ---------- docker ----------
ensure_docker() {
  if ! command -v curl >/dev/null 2>&1; then
    info "Installing prerequisites (curl, ca-certificates)..."
    if command -v apt-get >/dev/null 2>&1; then
      run $SUDO apt-get update -y; run $SUDO apt-get install -y curl ca-certificates
    elif command -v dnf >/dev/null 2>&1; then run $SUDO dnf install -y curl ca-certificates
    elif command -v yum >/dev/null 2>&1; then run $SUDO yum install -y curl ca-certificates
    elif command -v apk >/dev/null 2>&1; then run $SUDO apk add --no-cache curl ca-certificates
    fi
  fi
  if command -v docker >/dev/null 2>&1; then
    info "Docker already installed: $(docker --version)"
  else
    info "Installing Docker (get.docker.com)..."
    if [ "$DRY_RUN" = 1 ]; then echo "[dry-run] curl -fsSL https://get.docker.com | $SUDO sh";
    else curl -fsSL https://get.docker.com | $SUDO sh; fi
  fi
  if [ "$DRY_RUN" = 0 ] && ! docker compose version >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      $SUDO apt-get update -y && $SUDO apt-get install -y docker-compose-plugin
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then run $SUDO systemctl enable --now docker
  elif command -v service >/dev/null 2>&1; then run $SUDO service docker start || true; fi
}

# ---------- deploy the new node with the same config ----------
deploy_new() {
  info "Deploying the new node in Docker with the SAME config"
  run $SUDO mkdir -p "$INSTALL_DIR/logs"
  run $SUDO cp -a "$OLD_CONFIG" "$INSTALL_DIR/config.json"
  run $SUDO chmod 600 "$INSTALL_DIR/config.json"
  local yml
  yml=$(cat <<EOF
services:
  v2node:
    image: $IMAGE
    container_name: v2node
    restart: unless-stopped
    network_mode: host
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    volumes:
      - ./config.json:/etc/v2node/config.json:ro
      - ./logs:/var/log/v2node
EOF
)
  if [ "$DRY_RUN" = 1 ]; then echo "$yml"; else
    printf '%s\n' "$yml" | $SUDO tee "$INSTALL_DIR/docker-compose.yml" >/dev/null
  fi
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] (cd $INSTALL_DIR && docker compose pull && docker compose up -d)"
  else
    ( cd "$INSTALL_DIR" && $SUDO docker compose pull && $SUDO docker compose up -d )
  fi
}

verify_new() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] would verify: container up + a listening socket owned by the v2node process (works at any log level), or 'inbound listening' in the logs; any ERROR/panic fails fast"
    return 0
  fi
  info "Verifying the new node (listening socket + no errors)..."
  local i logs
  for i in $(seq 1 30); do
    logs=$( cd "$INSTALL_DIR" && $SUDO docker compose logs --tail 80 2>/dev/null )
    if printf '%s' "$logs" | grep -qE "ERROR|panic"; then
      warn "errors in the new node logs:"
      printf '%s\n' "$logs" | grep -E "ERROR|panic" | tail -3
      return 1
    fi
    if printf '%s' "$logs" | grep -q "inbound listening"; then
      printf '%s\n' "$logs" | grep -E "got nodes info|inbound listening" | tail -2
      return 0
    fi
    # Log-level independent check: with Log.Level=warning the INFO
    # lines above never print, so also accept a listening socket
    # owned by the v2node process (host networking).
    if $SUDO ss -tulnp 2>/dev/null | grep -q '"v2node"'; then
      info "v2node process is listening:"
      $SUDO ss -tulnp 2>/dev/null | grep '"v2node"' | head -3
      return 0
    fi
    if ! ( cd "$INSTALL_DIR" && $SUDO docker compose ps --status running 2>/dev/null ) | grep -q v2node; then
      warn "container is not running"
      return 1
    fi
    sleep 2
  done
  warn "verification timed out"
  return 1
}

rollback() {
  warn "Rolling back to the old Go v2node..."
  if [ "$DRY_RUN" = 0 ]; then
    ( cd "$INSTALL_DIR" && $SUDO docker compose down ) || true
  else
    echo "[dry-run] (cd $INSTALL_DIR && docker compose down)"
  fi
  case "${OLD_SVC:-}" in
    systemd) run $SUDO systemctl enable --now v2node || true ;;
    openrc)  run $SUDO rc-update add v2node default || true; run $SUDO rc-service v2node start || true ;;
    *) : ;;
  esac
  local cid
  for cid in ${OLD_CONTAINERS:-}; do
    run $SUDO docker update --restart=unless-stopped "$cid" || true
    run $SUDO docker start "$cid" || true
  done
  if [ -z "${OLD_SVC:-}" ] && [ -z "${OLD_CONTAINERS:-}" ]; then
    warn "no old service/container to restart — old files are in $BACKUP_DIR"
  fi
  die "migration failed and was rolled back. Old node restored; backup kept at $BACKUP_DIR"
}

remove_old_files() {
  info "Removing old Go install files (backup stays at $BACKUP_DIR)..."
  run $SUDO rm -rf "$OLD_BIN_DIR"
  run $SUDO rm -f /etc/systemd/system/v2node.service /usr/bin/v2node
  if command -v systemctl >/dev/null 2>&1; then run $SUDO systemctl daemon-reload || true; fi
}

main() {
  info "v2node (Go) -> v2node-rust (Docker) migration"
  detect_old
  backup_old
  ensure_docker
  stop_old
  deploy_new
  if ! verify_new; then rollback; fi
  if [ "$REMOVE_OLD" = 1 ]; then remove_old_files; fi
  cat <<EOF

Migration complete. The new Rust node is running in Docker
with the same panel settings as the old Go node.

  Logs:         cd $INSTALL_DIR && docker compose logs -f
  Access log:   $INSTALL_DIR/logs/access.log
  Restart:      cd $INSTALL_DIR && docker compose restart
  Update:       cd $INSTALL_DIR && docker compose pull && docker compose up -d
  Rollback:     cd $INSTALL_DIR && docker compose down, then re-enable
                the old service (backup: $BACKUP_DIR)
EOF
}

main "$@"
