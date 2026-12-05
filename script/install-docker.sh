#!/usr/bin/env bash
# v2node-rust — smart installer / migrator / updater.
#
# One command:
#   wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install-docker.sh && bash install-docker.sh
#
# The script inspects the server first and does the right thing:
#   * Nothing installed        -> fresh install: installs Docker +
#                                 prerequisites if needed, asks for the
#                                 panel address / node ID / node key,
#                                 starts the node in Docker.
#   * Old Go v2node as a       -> migration: backs the old install up,
#     systemd/OpenRC service      stops it, starts the new node in
#                                 Docker with the SAME config. Rolls
#                                 back automatically if the new node
#                                 fails verification.
#   * Old Go v2node in Docker  -> same migration (the old container is
#                                 stopped and its restart disabled).
#   * New v2node-rust already  -> update: pulls the latest image and
#     installed                   recreates the container, and says so.
#
# Flags (all optional):
#   --api-host URL   Panel address (fresh install; skips the prompt)
#   --node-id N      Node ID (fresh install)
#   --api-key KEY    Node key (fresh install)
#   --dir DIR        Install directory (default /opt/v2node-docker)
#   --image IMAGE    Image to run (default ghcr.io/hello963world/v2node-rust:latest)
#   --dry-run        Print what would happen, change nothing
#   --keep-old       Migration only: keep the old install and the
#                    backup instead of deleting them completely
#   --yes            Non-interactive: fail instead of prompting
#
# Env overrides (testing / unusual layouts):
#   OLD_CONFIG       Old config path (default /etc/v2node/config.json)
#   OLD_BIN_DIR      Old binary dir (default /usr/local/v2node)

set -euo pipefail

INSTALL_DIR="/opt/v2node-docker"
IMAGE="ghcr.io/hello963world/v2node-rust:latest"
OLD_CONFIG="${OLD_CONFIG:-/etc/v2node/config.json}"
OLD_BIN_DIR="${OLD_BIN_DIR:-/usr/local/v2node}"
API_HOST=""
NODE_ID=""
API_KEY=""
DRY_RUN=0
ASSUME_YES=0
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
    --api-host) API_HOST="$2"; shift 2 ;;
    --node-id)  NODE_ID="$2";  shift 2 ;;
    --api-key)  API_KEY="$2";  shift 2 ;;
    --dir)      INSTALL_DIR="$2"; shift 2 ;;
    --image)    IMAGE="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    --keep-old) KEEP_OLD=1; shift ;;
    --yes)      ASSUME_YES=1; shift ;;
    -h|--help)  sed -n '2,40p' "$0"; exit 0 ;;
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

# ================= detection =================
HAVE_DOCKER=0
OUR_INSTALL=0
OLD_SERVICE=""
OLD_SERVICE_ACTIVE=0
OLD_CONTAINERS=""
OLD_IMAGES=""
OLD_CFG_CANDIDATE=""
OLD_COMPOSE_DIR=""
OLD_COMPOSE_SERVICE=""
OLD_CONFIG_EXISTS=0
KEEP_OLD=0

detect() {
  command -v docker >/dev/null 2>&1 && HAVE_DOCKER=1

  # Our own install: our compose file in INSTALL_DIR, or a running
  # container from our image.
  if [ -f "$INSTALL_DIR/docker-compose.yml" ] \
     && grep -q "v2node-rust" "$INSTALL_DIR/docker-compose.yml" 2>/dev/null; then
    OUR_INSTALL=1
  fi

  # Old service (systemd / OpenRC)
  if command -v systemctl >/dev/null 2>&1 \
     && systemctl list-unit-files v2node.service 2>/dev/null | grep -q "^v2node"; then
    OLD_SERVICE="systemd"
    systemctl is-active --quiet v2node 2>/dev/null && OLD_SERVICE_ACTIVE=1
  elif [ -f /etc/init.d/v2node ]; then
    OLD_SERVICE="openrc"
    OLD_SERVICE_ACTIVE=1
  fi

  [ -f "$OLD_CONFIG" ] && OLD_CONFIG_EXISTS=1

  # Old node in Docker: a container (running or stopped) that
  # mounts the old config dir and does NOT run our image.
  # Containers we renamed in an earlier run (v2node-go-old*) are
  # the kept old deployment — not a new migration trigger.
  if [ "$HAVE_DOCKER" = 1 ]; then
    local cid cimg cmounts cname
    for cid in $(docker ps -aq 2>/dev/null); do
      cname=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's|^/||')
      case "$cname" in v2node-go-old*) continue ;; esac
      cimg=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || echo "")
      case "$cimg" in *v2node-rust*) OUR_INSTALL=1; continue ;; esac
      cmounts=$(docker inspect --format '{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' "$cid" 2>/dev/null || echo "")
      case "$cmounts" in
        *"/etc/v2node"*)
          OLD_CONTAINERS="$OLD_CONTAINERS $cid"
          OLD_IMAGES="$OLD_IMAGES $cimg"
          # Where does the container get its config from? The
          # host path behind its /etc/v2node mount — the config
          # may live in a project dir, not /etc/v2node itself.
          if [ -z "$OLD_CFG_CANDIDATE" ]; then
            local pairs src dst
            pairs=$(docker inspect --format '{{range .Mounts}}{{.Source}}|{{.Destination}};{{end}}' "$cid" 2>/dev/null || echo "")
            local IFS_OLD="$IFS"; IFS=';'
            for pair in $pairs; do
              IFS="$IFS_OLD"
              src="${pair%%|*}"; dst="${pair##*|}"
              if [ "$dst" = "/etc/v2node" ]; then OLD_CFG_CANDIDATE="$src/config.json"; fi
              if [ "$dst" = "/etc/v2node/config.json" ]; then OLD_CFG_CANDIDATE="$src"; fi
              IFS=';'
            done
            IFS="$IFS_OLD"
          fi
          # Remember its compose project so cleanup can remove
          # the service definition there too.
          local wdir svc
          wdir=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$cid" 2>/dev/null || echo "")
          svc=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$cid" 2>/dev/null || echo "")
          if [ -n "$wdir" ] && [ -n "$svc" ]; then
            OLD_COMPOSE_DIR="$wdir"
            OLD_COMPOSE_SERVICE="$svc"
          fi
          ;;
      esac
    done
  fi
}

# ================= prerequisites / docker =================
install_prereqs() {
  local missing=""
  for c in curl python3; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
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
    HAVE_DOCKER=1
  fi
  if [ "$DRY_RUN" = 0 ] && ! docker compose version >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      info "Installing docker compose plugin..."
      $SUDO apt-get update -y && $SUDO apt-get install -y docker-compose-plugin
    fi
  fi
  docker compose version >/dev/null 2>&1 || [ "$DRY_RUN" = 1 ] \
    || die "docker compose plugin is not available"
  if command -v systemctl >/dev/null 2>&1; then
    run $SUDO systemctl enable --now docker
  elif command -v service >/dev/null 2>&1; then
    run $SUDO service docker start || true
  fi
}

# ================= compose / config =================
compose_yml() {
  cat <<EOF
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
}

write_compose() {
  info "Writing $INSTALL_DIR/docker-compose.yml (image: $IMAGE)"
  if [ "$DRY_RUN" = 1 ]; then compose_yml; else
    compose_yml | $SUDO tee "$INSTALL_DIR/docker-compose.yml" >/dev/null
  fi
}

# If the old container is literally named "v2node", the new
# container cannot take the name. Rename the old one out of the
# way (rollback renames it back).
rename_old_if_named_v2node() {
  local cid="$1" cname newname
  cname=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's|^/||')
  if [ "$cname" = "v2node" ]; then
    newname="v2node-go-old"
    if docker inspect "$newname" >/dev/null 2>&1; then newname="v2node-go-old-$(date +%s)"; fi
    info "Renaming the old container 'v2node' -> '$newname' (the new node needs the name)"
    run $SUDO docker rename "$cid" "$newname" || true
  fi
}

# Deploy-time guard (all modes): a foreign container squatting
# on the name "v2node" gets renamed before compose up.
ensure_name_free() {
  [ "$HAVE_DOCKER" = 1 ] || return 0
  local existing eimg
  existing=$(docker ps -aq --filter "name=^/v2node$" 2>/dev/null | head -1)
  if [ -n "$existing" ]; then
    eimg=$(docker inspect --format '{{.Config.Image}}' "$existing" 2>/dev/null || echo "")
    case "$eimg" in *v2node-rust*) : ;; *) rename_old_if_named_v2node "$existing" ;; esac
  fi
}

deploy() { # deploy — assumes $INSTALL_DIR/config.json is in place
  ensure_name_free
  run $SUDO mkdir -p "$INSTALL_DIR/logs"
  write_compose
  info "Pulling image and starting the node..."
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] (cd $INSTALL_DIR && docker compose pull && docker compose up -d)"
  else
    ( cd "$INSTALL_DIR" && $SUDO docker compose pull && $SUDO docker compose up -d )
  fi
}

verify_new() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] would verify: container up + a listening socket owned by the v2node process (works at any log level); any ERROR/panic fails fast"
    return 0
  fi
  info "Verifying the node (listening socket + no errors)..."
  local i logs
  for i in $(seq 1 30); do
    logs=$( cd "$INSTALL_DIR" && $SUDO docker compose logs --tail 80 2>/dev/null )
    if printf '%s' "$logs" | grep -qE "ERROR|panic"; then
      warn "errors in the node logs:"
      printf '%s\n' "$logs" | grep -E "ERROR|panic" | tail -3
      return 1
    fi
    if printf '%s' "$logs" | grep -q "inbound listening"; then
      printf '%s\n' "$logs" | grep -E "got nodes info|inbound listening" | tail -2
      return 0
    fi
    # Log-level independent: with Log.Level=warning the INFO lines
    # never print, so also accept a listening socket owned by the
    # v2node process (host networking).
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

node_version() {
  if [ "$DRY_RUN" = 1 ]; then echo "(dry-run) v2node vX.Y.Z"; return 0; fi
  $SUDO docker exec v2node v2node version 2>/dev/null | head -1 || echo "(unknown)"
}

footer() {
  cat <<EOF

$1
  Logs:         cd $INSTALL_DIR && docker compose logs -f
  Access log:   $INSTALL_DIR/logs/access.log
  Restart:      cd $INSTALL_DIR && docker compose restart
  Update:       cd $INSTALL_DIR && docker compose pull && docker compose up -d
  Stop/remove:  cd $INSTALL_DIR && docker compose down
EOF
}

# ================= mode: fresh =================
do_fresh() {
  info "No existing install found — fresh install."
  install_prereqs
  install_docker
  ask API_HOST "Panel address (e.g. https://panel.example.com/): "
  ask NODE_ID  "Node ID: "
  ask API_KEY  "Node key (API key): "
  [ -n "$API_HOST" ] || die "panel address is empty"
  case "$NODE_ID" in ''|*[!0-9]*) die "node ID must be a number" ;; esac
  [ -n "$API_KEY" ] || die "node key is empty"
  case "$API_HOST" in */) : ;; *) API_HOST="$API_HOST/" ;; esac

  run $SUDO mkdir -p "$INSTALL_DIR/logs"
  if [ -f "$INSTALL_DIR/config.json" ] && [ "$DRY_RUN" = 0 ]; then
    warn "config.json already exists in $INSTALL_DIR — keeping it"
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
  deploy
  verify_new || die "the node did not come up — check: cd $INSTALL_DIR && docker compose logs"
  footer "Done — fresh install complete. The node is running in Docker."
}

# ================= mode: migrate =================
show_old_settings() {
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
}

backup_old() {
  BACKUP_DIR="/opt/v2node-migration-backup-$(date +%Y%m%d-%H%M%S)"
  info "Backing up the old install to $BACKUP_DIR"
  run $SUDO mkdir -p "$BACKUP_DIR"
  run $SUDO cp -a "$OLD_CONFIG" "$BACKUP_DIR/config.json"
  if [ -d "$OLD_BIN_DIR" ]; then run $SUDO cp -a "$OLD_BIN_DIR" "$BACKUP_DIR/bin"; fi
  if [ -f /etc/systemd/system/v2node.service ]; then
    run $SUDO cp -a /etc/systemd/system/v2node.service "$BACKUP_DIR/"
  fi
  if [ -f /usr/bin/v2node ]; then run $SUDO cp -a /usr/bin/v2node "$BACKUP_DIR/v2node-mgmt"; fi
  if [ -f /usr/local/bin/v2node ]; then run $SUDO cp -a /usr/local/bin/v2node "$BACKUP_DIR/v2node-bin"; fi
}

stop_old() {
  info "Stopping the old node..."
  case "$OLD_SERVICE" in
    systemd) run $SUDO systemctl disable --now v2node || true ;;
    openrc)  run $SUDO rc-service v2node stop || true; run $SUDO rc-update del v2node default || true ;;
  esac
  local cid
  for cid in $OLD_CONTAINERS; do
    run $SUDO docker stop "$cid" || true
    run $SUDO docker update --restart=no "$cid" || true
    if [ "$DRY_RUN" = 0 ]; then rename_old_if_named_v2node "$cid"; fi
  done
}

rollback() {
  warn "Rolling back to the old Go v2node..."
  if [ "$DRY_RUN" = 0 ]; then
    ( cd "$INSTALL_DIR" && $SUDO docker compose down ) || true
  else
    echo "[dry-run] (cd $INSTALL_DIR && docker compose down)"
  fi
  case "$OLD_SERVICE" in
    systemd) run $SUDO systemctl enable --now v2node || true ;;
    openrc)  run $SUDO rc-update add v2node default || true; run $SUDO rc-service v2node start || true ;;
  esac
  local cid cname
  for cid in $OLD_CONTAINERS; do
    run $SUDO docker update --restart=unless-stopped "$cid" || true
    if [ "$DRY_RUN" = 0 ]; then
      cname=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's|^/||')
      case "$cname" in v2node-go-old*) run $SUDO docker rename "$cid" v2node || true ;; esac
    fi
    run $SUDO docker start "$cid" || true
  done
  die "migration failed and was rolled back. Old node restored; backup kept at $BACKUP_DIR"
}

# After a verified migration, remove the old deployment
# completely: containers + their images, the old service entry
# in its compose project, the systemd/OpenRC unit, old binaries
# and the old config dir, and this run's migration backup.
# (--keep-old skips this and keeps everything.)
cleanup_old() {
  if [ "$KEEP_OLD" = 1 ]; then
    info "Keeping the old install (--keep-old). Backup: $BACKUP_DIR"
    return 0
  fi
  info "Removing the old deployment completely..."
  local cid img
  for cid in $OLD_CONTAINERS; do
    run $SUDO docker rm "$cid" || true
  done
  for img in $OLD_IMAGES; do
    if [ "$DRY_RUN" = 0 ] && [ -n "$(docker ps -a -q --filter "ancestor=$img" 2>/dev/null)" ]; then
      warn "image $img still used by another container — keeping it"
    else
      run $SUDO docker rmi "$img" || true
    fi
  done
  # Remove the old service from its own compose project so a
  # later `docker compose up` there cannot resurrect it.
  if [ -n "$OLD_COMPOSE_DIR" ] && [ -n "$OLD_COMPOSE_SERVICE" ]; then
    local cf=""
    for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
      [ -f "$OLD_COMPOSE_DIR/$f" ] && cf="$OLD_COMPOSE_DIR/$f" && break
    done
    if [ -n "$cf" ]; then
      if [ "$DRY_RUN" = 1 ]; then
        echo "[dry-run] remove service '$OLD_COMPOSE_SERVICE' from $cf (validated with docker compose config)"
      else
        cp -a "$cf" "$cf.tmp-migrate"
        if python3 - "$cf" "$OLD_COMPOSE_SERVICE" <<'PYEOF' && ( cd "$OLD_COMPOSE_DIR" && docker compose config -q 2>/dev/null )
import sys
path, svc = sys.argv[1], sys.argv[2]
lines = open(path).read().splitlines(keepends=True)
out, skip = [], False
for ln in lines:
    stripped = ln.strip()
    indent = len(ln) - len(ln.lstrip())
    if not skip and indent == 2 and stripped == svc + ":":
        skip = True
        continue
    if skip and stripped and indent <= 2:
        skip = False
    if not skip:
        out.append(ln)
open(path, "w").writelines(out)
PYEOF
        then
          rm -f "$cf.tmp-migrate"
          info "Removed service '$OLD_COMPOSE_SERVICE' from $cf"
        else
          mv "$cf.tmp-migrate" "$cf"
          warn "could not safely edit $cf — the old service definition is still there; the stopped container and image are removed, so it cannot run unless the image is rebuilt"
        fi
      fi
    fi
  fi
  case "$OLD_SERVICE" in
    systemd) run $SUDO rm -f /etc/systemd/system/v2node.service; run $SUDO systemctl daemon-reload || true ;;
    openrc)  run $SUDO rm -f /etc/init.d/v2node ;;
  esac
  run $SUDO rm -f /usr/bin/v2node /usr/local/bin/v2node
  if [ -d "$OLD_BIN_DIR" ]; then run $SUDO rm -rf "$OLD_BIN_DIR"; fi
  # The old config dir: the new node uses its own copy in
  # $INSTALL_DIR, so the old one goes too.
  if [ "$OLD_CONFIG" = "/etc/v2node/config.json" ]; then
    run $SUDO rm -rf /etc/v2node
  else
    run $SUDO rm -f "$OLD_CONFIG"
  fi
  if [ -n "$BACKUP_DIR" ]; then run $SUDO rm -rf "$BACKUP_DIR"; fi
  info "Old deployment removed."
}

# If the default old-config path does not exist, try to locate
# the real one: the -c/--config argument of the old service's
# ExecStart, or the other common install layout.
find_old_config() {
  if [ -f "$OLD_CONFIG" ]; then return 0; fi
  local found=""
  # The host path behind the old container's /etc/v2node mount.
  if [ -n "$OLD_CFG_CANDIDATE" ] && [ -f "$OLD_CFG_CANDIDATE" ]; then
    found="$OLD_CFG_CANDIDATE"
  fi
  if [ -z "$found" ] && [ "$OLD_SERVICE" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
    found=$(systemctl cat v2node.service 2>/dev/null \
      | grep -oE "(-c|--config)[= ][^ ]+" | head -1 | sed -E "s/^(-c|--config)[= ]//")
  fi
  if [ -z "$found" ] && [ -f /etc/init.d/v2node ]; then
    found=$(grep -oE "(-c|--config)[= ][^ ]+" /etc/init.d/v2node 2>/dev/null | head -1 | sed -E "s/^(-c|--config)[= ]//")
  fi
  if [ -z "$found" ]; then
    for p in /usr/local/v2node/config.json /etc/v2node/config.json; do
      [ -f "$p" ] && found="$p" && break
    done
  fi
  if [ -n "$found" ] && [ -f "$found" ]; then
    info "Old config found at $found"
    OLD_CONFIG="$found"
    OLD_CONFIG_EXISTS=1
    return 0
  fi
  return 1
}

do_migrate() {
  info "Old Go v2node detected — migrating to v2node-rust (Docker) with the same settings."
  if ! find_old_config; then
    warn "Detected an old v2node (service: ${OLD_SERVICE:-none}, containers:${OLD_CONTAINERS:- none}) but its config file was not found."
    warn "Looked at: /etc/v2node/config.json, the old container's /etc/v2node mount source, the service ExecStart, /usr/local/v2node/config.json."
    die "Point the script at the config and re-run:  OLD_CONFIG=/path/to/config.json bash install-docker.sh"
  fi
  show_old_settings
  backup_old
  install_prereqs
  install_docker
  stop_old
  info "Deploying the new node with the SAME config ($OLD_CONFIG)"
  run $SUDO mkdir -p "$INSTALL_DIR/logs"
  run $SUDO cp -a "$OLD_CONFIG" "$INSTALL_DIR/config.json"
  run $SUDO chmod 600 "$INSTALL_DIR/config.json"
  deploy
  verify_new || rollback
  cleanup_old
  if [ "$KEEP_OLD" = 1 ]; then
    footer "Migration complete — the new Rust node runs in Docker with the old node's settings. Backup: $BACKUP_DIR"
  else
    footer "Migration complete — the new Rust node runs in Docker with the old node's settings, and the old deployment was removed completely."
  fi
}

# ================= mode: update =================
do_update() {
  info "v2node-rust is already installed — updating it."
  install_prereqs
  install_docker
  info "Current version: $(node_version)"
  deploy
  verify_new || die "the updated node did not come up — check: cd $INSTALL_DIR && docker compose logs"
  info "Now running: $(node_version)"
  footer "Already installed — updated to the latest image. Nothing else changed."
}

# ================= main =================
main() {
  info "v2node-rust smart installer"
  detect
  if [ -n "$OLD_CONTAINERS" ] || [ "$OLD_SERVICE_ACTIVE" = 1 ]; then
    do_migrate
  elif [ "$OUR_INSTALL" = 1 ]; then
    do_update
  elif [ "$OLD_CONFIG_EXISTS" = 1 ] || [ -n "$OLD_SERVICE" ]; then
    do_migrate
  else
    do_fresh
  fi
}

main "$@"
