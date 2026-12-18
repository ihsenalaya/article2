#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "${1:?repository path}" && pwd)
mkdir -p "${2:?private output directory}"
out=$(cd "$2" && pwd)
base=5161f7c6979f37245fca8cea7813a7b158d8e0fa
rext=1e3202b351daf5377fd03a89dc07ac765322ab26
patches=campaigns/r1-r2-cpu-v2-20261209/protocol/REXT-R2-20261217-B/agent
test "$(git -c core.autocrlf=false -C "$repo" rev-parse "$rext:$patches")" = 9cb987fd025c14f23bf8de5bf8e1b067eaa5bf24
test "$(sha256sum "$here/b1-priority.patch" | cut -d' ' -f1)" = 73c345d8ea476a34c8b41f993a48cc624e522fe3d790e63a79dcbe48548fa493
src=$(mktemp -d "$out/source.XXXXXX")
cd "$src"
git -c core.autocrlf=false -C "$repo" archive "$base" ebpf-agent operator/go.mod operator/go.sum operator/api operator/pkg operator/internal/upstream | tar -xf -
git -c core.autocrlf=false -C "$repo" archive "$rext:$patches" | tar -xf -
cp agent_x86_bpfel.{go,o} ebpf-agent/internal/bpfobjs/
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOWORK=off
export GOFLAGS='-buildvcs=false -mod=readonly -p=3 -trimpath'
git apply --whitespace=nowarn "$here/s-r.patch"
git apply --whitespace=nowarn revocation-hooks.patch
(
    cd ebpf-agent
    go build -o "$out/agent-rext" ./cmd/agent
    go build -o "$out/revision-hook" ./cmd/startup-hook
    cd "$out"
    printf '%s\n' '61889dab1fe1f4702edc37baa1f03507c0f8e98d63c5ce6e788266251fd3838d  agent-rext' '0ab4cdc983c75cb603142672616d29b97fc3283d6a1d62e5d9798688e25b85aa  revision-hook' | sha256sum -c -
)
for delta in "$here/b1-priority.patch" "$here/e9-cycle.patch"; do
    git apply --whitespace=nowarn "$delta"
done
cp "$here"/e9_cycle*.go ebpf-agent/cmd/agent/
cd ebpf-agent
go version
go build -p 3 -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/agent" ./cmd/agent
go test -count=1 ./cmd/agent ./cmd/startup-hook | tee "$out/agent-tests.log"
python3 "$here/package.py" "$out"
