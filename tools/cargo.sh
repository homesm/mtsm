#!/bin/sh
# Runs a command inside the builder image (Rust 1.99.1, musl and Windows targets, zig, Node),
# which `sh homesm-kit/packaging/build-image.sh` makes once, with this repository at /src/mtsm.
# The target directory lives in the Docker volume `mtsm-target` (or MTSM_TARGET), the cargo
# registry in the volume HomeSM's builds use.
# Usage: tools/cargo.sh <command> [arguments], e.g. tools/cargo.sh cargo test --workspace
set -eu
here=$(cd "$(dirname "$0")/.." && pwd -W 2>/dev/null || pwd)
cache="${MTSM_TARGET:-mtsm-target}"
tty=""
[ -t 0 ] && tty="-it"
MSYS_NO_PATHCONV=1 exec docker run --rm $tty --label mtsm.ephemeral=1 \
  -v "$here:/src/mtsm" \
  -v homesm-cargo-registry:/usr/local/cargo/registry \
  -v "$cache:/target" \
  -v mtsm-ui-modules:/src/mtsm/ui/node_modules \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}" \
  -e CARGO_TARGET_DIR=/target \
  ${MTSM_DOCKER_ARGS:-} \
  -w /src/mtsm \
  homesm-build:4 "$@"
