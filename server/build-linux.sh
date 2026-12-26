#!/bin/sh
# Builds a static x86_64 Linux binary into dist/, using only Docker.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
# The container matches the server, so C code builds with its native compiler.
# On an ARM machine this runs under emulation and is slow.
docker run --rm --platform linux/amd64 \
  -v "$PWD":/src:ro -v "$PWD/dist":/out \
  -v tosh-cargo:/usr/local/cargo/registry -v tosh-target-amd64:/target \
  -e CARGO_TARGET_DIR=/target \
  -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  -w /src rust:1-slim sh -c '
    set -eu
    # ring, used to fetch the sign-in provider keys, compiles some C.
    apt-get update -qq && apt-get install -qq -y musl-tools >/dev/null
    export CC_x86_64_unknown_linux_musl=musl-gcc
    rustup target add x86_64-unknown-linux-musl
    cargo build --release --locked -p tosh-server --target x86_64-unknown-linux-musl
    cp /target/x86_64-unknown-linux-musl/release/tosh-server /out/'
