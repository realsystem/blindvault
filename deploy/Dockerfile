# syntax=docker/dockerfile:1
#
# One static musl binary in an empty image.
#   docker build -f deploy/Dockerfile --build-arg BIN=bv-server -t blindvault-server .
#   docker build -f deploy/Dockerfile --build-arg BIN=bv-agent  -t blindvault-agent  .
#
# The builder is Alpine so the host triple is x86_64-unknown-linux-musl and no rustup target download
# is needed. Pin RUST_IMAGE by digest in your own registry mirror for reproducible builds.
ARG RUST_IMAGE=rust:1.97-alpine

FROM ${RUST_IMAGE} AS build
ARG BIN=bv-server
RUN apk add --no-cache musl-dev gcc
WORKDIR /src
COPY . .
# An explicit --target keeps RUSTFLAGS off build scripts and proc-macros (which cannot be static).
# The release profile in Cargo.toml already sets lto, codegen-units=1, panic=abort and strip.
RUN RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --target x86_64-unknown-linux-musl -p "${BIN}" \
 && install -D "target/x86_64-unknown-linux-musl/release/${BIN}" /rootfs/bv \
 && install -d -m 0700 -o 65532 -g 65532 /rootfs/var/lib/blindvault /rootfs/var/lib/blindvault-agent

FROM scratch
COPY --from=build /rootfs/ /
USER 65532:65532
ENTRYPOINT ["/bv"]
