# syntax=docker/dockerfile:1
#
# Phase-0 FS deployment image: builds node-full / node-light / cli. Self-contained — it
# clones the sibling path-dependency `../pso-poseidon` (public, pinned to the commit the
# lockfile records) so `docker build` needs only this repo as context.
#
# Build context is the REPO ROOT (compose points `context: ..`, `dockerfile: deploy/Dockerfile`).

FROM rust:1.95-bookworm AS builder

# The workspace path-depends on ../pso-poseidon; pin to the lockfile's commit (tag v0.4.0).
ARG PSO_POSEIDON_REF=14fbb4616af90189a38b50449e026b7f5762f74b
RUN git clone https://github.com/psonet/pso-poseidon.git /build/pso-poseidon \
 && git -C /build/pso-poseidon checkout "${PSO_POSEIDON_REF}"

# The service repo goes in /build/fs so `../pso-poseidon` resolves to /build/pso-poseidon.
WORKDIR /build/fs
COPY . .
RUN cargo build --release --locked --bin node-full --bin node-light --bin cli

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 fs
COPY --from=builder \
     /build/fs/target/release/node-full \
     /build/fs/target/release/node-light \
     /build/fs/target/release/cli \
     /usr/local/bin/
USER fs
# Persistent dedup/FS store lives here (node-full writes $FP_STORAGE_DIR/node<index>);
# mount a volume at /data in the deployment.
ENV FP_STORAGE_DIR=/data
# Overridden per service in compose; the config path is passed as the command argument.
ENTRYPOINT ["node-full"]
