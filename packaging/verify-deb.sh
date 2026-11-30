#!/bin/sh
# Install the built .deb in a fresh distribution container, check what it
# put on disk, then remove and purge it and check that it cleaned up.
#
# Usage (as root, inside the container):  sh packaging/verify-deb.sh <dir-with-deb>
#
# Used by the release workflow's verify job; works the same locally:
#   podman run --rm -v "$PWD:/w:ro,Z" debian:12 sh /w/packaging/verify-deb.sh /w/dist
set -eu

dir="$(cd "$1" && pwd)"
# One architecture per directory in CI; take the single match.
set -- "$dir"/immurok-fprintd_*.deb
[ "$#" -eq 1 ] && [ -f "$1" ] || { echo "FAIL: expected exactly one immurok-fprintd .deb in $dir"; exit 1; }
deb="$1"

bin=/usr/libexec/immurok-fprintd
dropin=/usr/lib/systemd/system/fprintd.service.d/immurok-fprintd.conf

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# apt resolves Depends (fprintd); Recommends (immurok) is not in the archive
# and must not block the install.
apt-get install -y -qq "$deb" >/dev/null

dpkg -s immurok-fprintd | grep -q '^Status: install ok installed' || { echo "FAIL: not installed"; exit 1; }
[ -x "$bin" ] || { echo "FAIL: $bin missing"; exit 1; }
"$bin" --help >/dev/null || { echo "FAIL: $bin does not run (glibc too new?)"; exit 1; }
grep -qx "ExecStart=$bin" "$dropin" || { echo "FAIL: drop-in does not point at $bin"; exit 1; }
[ -f /usr/share/doc/immurok-fprintd/copyright ] || { echo "FAIL: copyright file missing"; exit 1; }

apt-get remove -y -qq immurok-fprintd >/dev/null
[ ! -e "$dropin" ] || { echo "FAIL: drop-in left behind after remove"; exit 1; }
[ ! -e "$bin" ] || { echo "FAIL: binary left behind after remove"; exit 1; }
dpkg --purge immurok-fprintd >/dev/null

# shellcheck disable=SC1091 # os-release exists in every target image
echo "OK: $(basename "$deb") installs, runs and removes cleanly on $(. /etc/os-release && echo "$PRETTY_NAME")"
