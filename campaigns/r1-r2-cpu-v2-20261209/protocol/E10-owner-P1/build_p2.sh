#!/usr/bin/env bash
# Rebuild the deployment executables only. No cluster or remote operations.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
out=${1:?pass a fresh output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
mkdir "$out/bin"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
test "$(go env GOVERSION)" = go1.25.14
cd "$repo/operator"
go build -trimpath -buildvcs=false -ldflags '-s -w' -o "$out/bin/manager" ./cmd
go build -trimpath -buildvcs=false -ldflags '-s -w' -o "$out/bin/verify-evidence" ./cmd/verify-evidence
for name in gpu-decision owner-policy; do
    go build -trimpath -buildvcs=false -o "$out/bin/$name" "./cmd/$name"
done
cd "$repo/ebpf-agent"
go build -trimpath -buildvcs=false -o "$out/bin/agent" ./cmd/agent
go build -trimpath -buildvcs=false -o "$out/bin/agent-owner-check" ./cmd/agent-owner-check
go build -trimpath -buildvcs=false -o "$out/bin/rg-observer" "$here/observer"/{main,kernel,simulate}.go
cd "$out"
sha256sum bin/* > binaries.sha256
sha256sum --check binaries.sha256
if [[ -n ${N10_OUT:-} ]]; then
    [[ "$N10_OUT" == /* ]]
    python3 -B "$here/oci_builder.py" --n10-out "$N10_OUT" --bin "$out/bin" --output "$out/oci"
fi
