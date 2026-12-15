#!/usr/bin/env bash
set -euo pipefail
cd "$1"
sha256sum -c binaries.sha256
for binary in agent manager; do
    tag=ghcr.io/ihsenalaya/runtimeguard-qcpu-$binary:p-1f905c6
    if [ "$binary" = manager ]; then tag=${tag}-m2; fi
    # Send only the statically linked executable and its Dockerfile.
    ctx=$(mktemp -d)
    cp "images/$binary" "$ctx/"
    if [ "$binary" = manager ]; then chmod 755 "$ctx/$binary"; fi
    user=65532
    if [ "$binary" = agent ]; then user=0; fi
    printf 'FROM scratch\nCOPY %s /%s\nUSER %s\nENTRYPOINT ["/%s"]\n' "$binary" "$binary" "$user" "$binary" > "$ctx/Dockerfile"
    docker build --platform linux/amd64 --provenance=false -t "$tag" "$ctx"
    test "$(docker image inspect "$tag" --format '{{.Os}}/{{.Architecture}}')" = linux/amd64
    rm "$ctx/Dockerfile" "$ctx/$binary"
    rmdir "$ctx"
done
