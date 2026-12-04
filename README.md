# v2node-rust

A V2Board backend node server, rewritten in Rust for performance.
Full documentation: [DOCS.md](DOCS.md).

## Install

### Easy install with Docker (recommended)

```sh
wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install-docker.sh && bash install-docker.sh
```

One smart script that inspects the server first:

- **Nothing installed** — installs Docker and prerequisites,
  asks for your panel address, node ID and node key, and
  starts the node from the official image
  (`ghcr.io/hello963world/v2node-rust`).
- **Old Go v2node found** (systemd/OpenRC service *or* a
  Docker container) — backs it up, stops it, and migrates to
  the new node with the same settings, with automatic
  rollback if the new node fails verification.
- **v2node-rust already installed** — updates it to the
  latest image and says so.

Non-interactive fresh install: `bash install-docker.sh --api-host URL --node-id N --api-key KEY`

### One-click (systemd)

```sh
wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install.sh && bash install.sh
```

Installs the latest release to `/usr/local/v2node/` and sets up
the `v2node` systemd service and management command. To generate
the config non-interactively:

```sh
bash install.sh --api-host https://example.com/ --node-id 1 --api-key <key>
```

Management: `v2node start | stop | restart | status | log | update | uninstall`

### Docker

```sh
# put your node config at ./config.json, then:
docker compose up -d
docker compose logs -f
```

Image: `ghcr.io/hello963world/v2node-rust:latest` (host
networking; `config.json` is mounted at
`/etc/v2node/config.json`).

### From a release (manual)

Download `v2node-linux-64.zip` or `v2node-linux-arm64-v8a.zip`
from the [releases page](https://github.com/hello963world/v2node-rust/releases),
unzip, and run:

```sh
./v2node server --config /etc/v2node/config.json
```

### From source

```sh
cargo build --release
./target/release/v2node server --config /etc/v2node/config.json
```
