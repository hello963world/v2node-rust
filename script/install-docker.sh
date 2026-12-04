#!/usr/bin/env bash
# v2node-rust — easy Docker installer.
#
# One command:
#   wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install-docker.sh && bash install-docker.sh
#
# What it does:
#   1. Installs Docker (+ compose plugin) if missing, plus prerequisites.
#   2. Asks for the panel address, node ID and node key (or takes flags).
#   3. Writes config.json + docker-compose.yml and starts the node with
#      the official image ghcr.io/hello963world/v2node-rust:latest.
#
# Flags (all optional; flags skip the matching prompt):
#   --api-host URL   Panel address, e.g. https://panel.example.com/
#   --node-id N      Node ID from the panel
#   --api-key KEY    Node key from the panel
#   --dir DIR        Install directory (default /opt/v2node-docker)
#   --image IMAGE    Image to run (default ghcr.io/hello963world/v2node-rust:latest)
#   --dry-run        Print what would happen, change nothing
#   --yes            Non-interactive: fail instead of prompting

set -euo pipefail

INSTALL_DIR="/opt/v2node-docker"
IMAGE="ghcr.io/hello963world/v2node-rust:latest"
API_HOST=""
NODE_ID=""
API_KEY=""
DRY_RUN=0
ASSUME_YES=0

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
    --api-host) API_HOST="$2"; shift 2 ;;
    --node-id)  NODE_ID="$2";  shift 2 ;;
    --api-key)  API_KEY="$2";  shift 2 ;;
    --dir)      INSTALL_DIR="$2"; shift 2 ;;
    --image)    IMAGE="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    --yes)      ASSUME_YES=1; shift ;;
    -h|--help)  sed -n '2,30p' "$0"; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

ask() { # ask VAR "Prompt" — fills VAR if empty; dies in --yes mode
  local var="$1" prompt="$2" cur="${!1:-}"
  if [ -n "$cur" ]; then return 0; fi
  if [ "$ASSUME_YES" = 1 ]; then die "missing value for $var (use --yes only with all flags set)"; fi
  if [ ! -t 0 ]; then die "no terminal for prompt and $var not given as a flag"; fi
  local val=""
  read -r -p "$prompt" val
  printf -v "$var" '%s' "$val"
}

# ---------- prerequisites ----------
install_prereqs() {
  local missing=""
  for c in curl; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
  if [ -n "$missing" ]; then
    info "Installing prerequisites:$missing"
    if command -v apt-get >/dev/null 2>&1; then
      run $SUDO apt-get update -y
      run $SUDO apt-get install -y $missing ca-certificates
    elif command -v dnf >/dev/null 2>&1; then
      run $SUDO dnf install -y $missing ca-certificates
    elif command -v yum >/dev/null 2>&1; then
      run $SUDO yum install -y $missing ca-certificates
    elif command -v apk >/dev/null 2>&1; then
      run $SUDO apk add --no-cache $missing ca-certificates
    else
      warn "unknown package manager — please install:$missing manually"
    fi
  fi
}

install_docker() {
  if command -v docker >/dev/null 2>&1; then
    info "Docker already installed: $(docker --version)"
  else
    info "Docker not found — installing (get.docker.com)..."
    if [ "$DRY_RUN" = 1 ]; then
      echo "[dry-run] curl -fsSL https://get.docker.com | $SUDO sh"
    else
      curl -fsSL https://get.docker.com | $SUDO sh
    fi
  fi
  # compose plugin
  if [ "$DRY_RUN" = 0 ] && ! docker compose version >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      info "Installing docker compose plugin..."
      $SUDO apt-get update -y && $SUDO apt-get install -y docker-compose-plugin
    fi
  fi
  docker compose version >/dev/null 2>&1 || [ "$DRY_RUN" = 1 ] \
    || die "docker compose plugin is not available"
  # make sure the daemon is up
  if command -v systemctl >/dev/null 2>&1; then
    run $SUDO systemctl enable --now docker
  elif command -v service >/dev/null 2>&1; then
    run $SUDO service docker start || true
  fi
}

# ---------- panel details ----------
collect_config() {
  ask API_HOST "Panel address (e.g. https://panel.example.com/): "
  ask NODE_ID  "Node ID: "
  ask API_KEY  "Node key (API key): "
  [ -n "$API_HOST" ] || die "panel address is empty"
  case "$NODE_ID" in ''|*[!0-9]*) die "node ID must be a number" ;; esac
  [ -n "$API_KEY" ] || die "node key is empty"
  case "$API_HOST" in */) : ;; *) API_HOST="$API_HOST/" ;; esac
}

write_files() {
  run $SUDO mkdir -p "$INSTALL_DIR/logs"
  if [ -f "$INSTALL_DIR/config.json" ] && [ "$DRY_RUN" = 0 ]; then
    warn "config.json already exists in $INSTALL_DIR — keeping it (delete it to re-enter panel details)"
  else
    info "Writing $INSTALL_DIR/config.json"
    local cfg
    cfg=$(cat <<EOF
{
    "Log": {
        "Level": "info",
        "Output": "",
        "Access": "/var/log/v2node/access.log"
    },
    "Nodes": [
        {
            "ApiHost": "$API_HOST",
            "NodeID": $NODE_ID,
            "ApiKey": "$API_KEY",
            "Timeout": 15
        }
    ],
    "PprofPort": 0
}
EOF
)
    if [ "$DRY_RUN" = 1 ]; then echo "$cfg"; else
      printf '%s\n' "$cfg" | $SUDO tee "$INSTALL_DIR/config.json" >/dev/null
      $SUDO chmod 600 "$INSTALL_DIR/config.json"
    fi
  fi
  info "Writing $INSTALL_DIR/docker-compose.yml (image: $IMAGE)"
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
}

start_node() {
  info "Pulling image and starting the node..."
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] (cd $INSTALL_DIR && docker compose pull && docker compose up -d)"
    return 0
  fi
  ( cd "$INSTALL_DIR" && $SUDO docker compose pull && $SUDO docker compose up -d )
  sleep 3
  ( cd "$INSTALL_DIR" && $SUDO docker compose ps )
}

main() {
  info "v2node-rust Docker installer"
  install_prereqs
  install_docker
  collect_config
  write_files
  start_node
  cat <<EOF

Done. The node is running in Docker.

  Logs:         cd $INSTALL_DIR && docker compose logs -f
  Access log:   $INSTALL_DIR/logs/access.log
  Restart:      cd $INSTALL_DIR && docker compose restart
  Update:       cd $INSTALL_DIR && docker compose pull && docker compose up -d
  Stop/remove:  cd $INSTALL_DIR && docker compose down
EOF
}

main "$@"
