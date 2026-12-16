#!/usr/bin/env bash
# Local build only. No registry writes.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
out=$(realpath -e "$1")
(cd "$out/bin"; sha256sum --strict -c "$here/checks/binaries.sha256")
mkdir "$out/context"
for name in baseline-agent revision-agent baseline-manager revision-manager baseline-runtime-guard-launcher revision-runtime-guard-launcher common-probe; do
    binary=${name#*-}
    ctx="$out/context/$name"
    mkdir "$ctx"
    install -m755 "$out/bin/$name" "$ctx/$binary"
    uid=65532
    if test "$binary" = agent; then uid=0; fi
    printf 'FROM scratch\nCOPY %s /%s\nUSER %s\nENTRYPOINT ["/%s"]\n' "$binary" "$binary" "$uid" "$binary" > "$ctx/Dockerfile"
    short=$(sha256sum "$ctx/$binary" | cut -c1-16)
    ref="ghcr.io/ihsenalaya/runtimeguard-qcpu-$binary:s-$short"
    docker build --quiet --network none --platform linux/amd64 --provenance=false -t "$ref" "$ctx"
    test "$(docker image inspect "$ref" --format '{{.Os}}/{{.Architecture}}')" = linux/amd64
    docker image inspect "$ref" --format "{{.Id}} $name $ref" >> "$out/local-images.txt"
done
