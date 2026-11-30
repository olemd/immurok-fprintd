#!/bin/sh
# Build the release .deb inside a Debian 12 container (rootless podman).
#
# Why a container: the binary links against glibc, and a .deb built on a
# newer distribution (this one's glibc) gets a libc6 dependency that Debian
# 12 / Ubuntu 24.04 cannot satisfy. Debian 12 has the oldest glibc we
# target, so building there yields a package that installs on all of them.
#
# Usage:  scripts/build-deb.sh            # native architecture → dist/
#         ARCH=arm64 scripts/build-deb.sh # needs qemu-user-static/binfmt
#
# The source tree is mounted read-only and copied inside the container, so
# the build never writes into your checkout except dist/.
set -eu

IMAGE="${IMAGE:-docker.io/library/debian:12}"
RUST_VERSION="${RUST_VERSION:-1.92.0}"
CARGO_DEB_VERSION="${CARGO_DEB_VERSION:-3.4.1}"
ARCH="${ARCH:-}"

root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/dist"

platform=""
if [ -n "$ARCH" ]; then
    platform="--platform=linux/$ARCH"
fi

# shellcheck disable=SC2086 # $platform is empty or a single word
podman run --rm $platform \
    -v "$root:/src:ro,Z" \
    -v "$root/dist:/out:Z" \
    -v immurok-fprintd-cargo:/root/.cargo \
    -e RUST_VERSION="$RUST_VERSION" \
    -e CARGO_DEB_VERSION="$CARGO_DEB_VERSION" \
    "$IMAGE" sh -euc '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -qq -y --no-install-recommends \
            ca-certificates curl gcc libc6-dev dpkg-dev >/dev/null
        export PATH="/root/.cargo/bin:$PATH"
        if ! rustup --version >/dev/null 2>&1; then
            curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs \
                | sh -s -- -y --profile minimal --default-toolchain "$RUST_VERSION"
        fi
        rustup toolchain install --profile minimal "$RUST_VERSION"
        rustup default "$RUST_VERSION"
        if [ "$(cargo deb --version 2>/dev/null)" != "cargo-deb $CARGO_DEB_VERSION" ]; then
            cargo install --locked cargo-deb --version "$CARGO_DEB_VERSION"
        fi
        build="$(mktemp -d)"
        trap "rm -rf \"$build\"" EXIT
        cp -a /src/. "$build/"
        rm -rf "$build/target" "$build/dist"
        cd "$build"
        cargo test --release --locked --bin immurok-fprintd
        cargo deb --locked --output /out/
    '

ls -l "$root"/dist/*.deb
