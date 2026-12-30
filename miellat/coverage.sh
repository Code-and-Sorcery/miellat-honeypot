#!/bin/sh
# Checks format and lint, then tests and coverage, in a Linux container, as root like in Home Assistant.
set -eu
cd "$(dirname "$0")"
docker build -q -t miellat-coverage - <<'D'
FROM rust:1-slim
RUN rustup component add llvm-tools clippy rustfmt \
 && cargo install --locked cargo-llvm-cov
D
docker run --rm -v "$PWD:/src:ro" -v miellat-coverage:/target -v miellat-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -w /src miellat-coverage \
  sh -c 'cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings &&
    cargo llvm-cov --locked --show-missing-lines --fail-under-lines 100 --fail-under-functions 100'
