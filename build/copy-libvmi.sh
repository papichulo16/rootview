#!/usr/bin/env bash
# pulls libvmi's shared libraries out of the built docker image and drops
# them in the repo root next to librootview.so, where its $ORIGIN rpath looks
# for them first. only needed if the host has no libvmi of its own (e.g. a
# laptop driving a phone over pkvm-vmi) - see README.
#
# libvmi opens libkvmi.so at runtime by name, so a copy here would not be
# found; a kvm-vmi host already has libkvmi installed.
set -euo pipefail

IMAGE="${1:-rootview}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

tmp="$(mktemp -d)"
container="$(docker create "$IMAGE")"
cleanup() {
    docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

docker cp "$container:/usr/local/lib/." "$tmp"

copied=0
for f in "$tmp"/libvmi.so*; do
    [ -e "$f" ] || continue
    cp -P "$f" "$REPO_ROOT/"
    copied=$((copied + 1))
done

if [ "$copied" -eq 0 ]; then
    echo "error: no libvmi.so* found in $IMAGE:/usr/local/lib - was it built with 'docker build -f build/Dockerfile -t $IMAGE .'?" >&2
    exit 1
fi

echo "copied $copied file(s) to $REPO_ROOT:"
ls -la "$REPO_ROOT"/libvmi.so*
