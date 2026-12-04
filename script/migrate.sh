#!/usr/bin/env bash
# v2node-rust — migration entry point.
#
# This is a thin wrapper: the smart installer (install-docker.sh)
# already detects an old Go v2node — whether it runs as a systemd /
# OpenRC service or as a Docker container — and migrates it to the
# new Docker deployment with the same settings, with backup and
# automatic rollback. It also handles fresh installs and updates.
#
#   wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/migrate.sh && bash migrate.sh
#
# All arguments are passed through to install-docker.sh.

set -euo pipefail

BASE="https://raw.githubusercontent.com/hello963world/v2node-rust/main/script"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$BASE/install-docker.sh" -o "$TMP/install-docker.sh"
elif command -v wget >/dev/null 2>&1; then
  wget -q "$BASE/install-docker.sh" -O "$TMP/install-docker.sh"
else
  echo "error: need curl or wget to download the installer" >&2
  exit 1
fi

bash "$TMP/install-docker.sh" "$@"
