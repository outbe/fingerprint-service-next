# syntax=docker/dockerfile:1
#
# Phase-0 FS deployment image: builds node-full / node-light / cli. Self-contained — the
# cross-repo `pso-poseidon` dep is a git dependency (pinned in Cargo.lock), so `cargo
# build` fetches it; no clone step needed. Base images match the org convention
# (rust:1.99.1-bookworm builder -> debian:bookworm-slim runtime, cf. pso-chain-next).
#
# Build context is the REPO ROOT (compose points `context: ..`, `dockerfile: deploy/Dockerfile`).

FROM rust:1.99.1-bookworm AS builder
# aws-lc-sys (via commonware-cryptography → aws-lc-rs) drives a CMake native build; the
# minimal rust image lacks cmake (unlike ubuntu-latest CI runners), so install it here.
# clang is cheap insurance for aws-lc-sys's bindgen fallback.
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang \
 && rm -rf /var/lib/apt/lists/*
# volo-build (fp-grpc's codegen) runs rustfmt on the generated stubs; the rust image's
# toolchain is installed with the minimal profile, which omits it (CI runners have it).
RUN rustup component add rustfmt
WORKDIR /build
COPY . .
# pso-poseidon (and any other git dep) resolves from the committed Cargo.lock; --locked
# keeps the image build byte-reproducible.
RUN cargo build --release --locked --bin node-full --bin node-light --bin cli

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 fs \
 && mkdir -p /data && chown fs:fs /data
COPY --from=builder \
     /build/target/release/node-full \
     /build/target/release/node-light \
     /build/target/release/cli \
     /usr/local/bin/
USER fs
# Persistent dedup/FS store lives here (node-full writes $FP_STORAGE_DIR/node<index>);
# mount a volume at /data in the deployment.
ENV FP_STORAGE_DIR=/data
# Overridden per service in compose; the config path is passed as the command argument.
# Liveness is checked per-service in compose (a `cli compute` probe on that node's port).
ENTRYPOINT ["node-full"]
