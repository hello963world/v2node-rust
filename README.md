# v2node-rust
A v2board backend base on moddified xray-core.
A V2Board node server based on a modified xray-core.

**Note: This project must be used together with the [modified V2Board](https://github.com/wyx2685/v2board)**

## Software Installation

### One-Click Installation

```
wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install.sh && bash install.sh
```

## Build
``` bash
GOEXPERIMENT=jsonv2 go build -v -o build_assets/v2node -trimpath -ldflags "-X 'github.com/hello963world/v2node-rust/cmd.version=$version' -s -w -buildid="
```

## Stars Growth History

[![Stargazers over time](https://starchart.cc/hello963world/v2node-rust.svg?variant=adaptive)](https://starchart.cc/hello963world/v2node-rust)
