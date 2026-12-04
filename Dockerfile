# v2node-rust — multi-stage build
#
# Stage 1 builds the release binary; stage 2 is a slim runtime
# image with just the binary and CA certificates (the panel API
# is HTTPS). The container expects its config at
# /etc/v2node/config.json — mount it in (see docker-compose.yml).

FROM rust:1-bookworm AS builder
WORKDIR /build
COPY . .
ARG V2NODE_VERSION=dev
RUN V2NODE_VERSION=$V2NODE_VERSION cargo build --release --locked \
    && strip target/release/v2node

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/v2node /usr/local/bin/v2node
WORKDIR /etc/v2node
ENTRYPOINT ["v2node", "server", "-c", "/etc/v2node/config.json"]
