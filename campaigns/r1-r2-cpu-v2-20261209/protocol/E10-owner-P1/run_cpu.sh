#!/usr/bin/env bash
# CPU-only regression. Does not reserve slots or launch a cluster.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
: "${OPA:?set OPA to an absolute path}" "${BAO:?set BAO to an absolute path}"
py=${PYTHON:-python3}
out=${1:-$(mktemp -d)}
mkdir -p "$out/bin"
out=$(cd "$out" && pwd)
test ! -e "$out/replay"
ln -s "$OPA" "$out/opa"
ln -s "$BAO" "$out/bao"
"$OPA" version
"$BAO" version
"$OPA" check --strict "$here/launch.rego"
go version
export CGO_ENABLED=0
cd "$repo/operator"
go test -count=1 ./pkg/token ./cmd/gpu-decision ./cmd/owner-policy ./cmd/verify-evidence
go test -count=1 -run 'Test(E10|Owner|GPU|.*Deriv.*)' ./internal/controller
for cmd in gpu-decision owner-policy verify-evidence; do
  go build -trimpath -buildvcs=false -o "$out/bin/$cmd" "./cmd/$cmd"
done
cd "$repo/ebpf-agent"
go test -count=1 ./cmd/agent-owner-check ./internal/gpugate ./internal/trustverify ./cmd/agent ./internal/policy ./internal/loader
go build -trimpath -buildvcs=false -o "$out/bin/agent-owner-check" ./cmd/agent-owner-check
go test -count=1 "$here"/observer/*.go
go build -trimpath -buildvcs=false -o "$out/bin/rg-observer" "$here"/observer/*.go
"$py" -B "$here/rehearsal.py" "$out" "$out/replay"
sha256sum "$out"/bin/* "$OPA" "$BAO"
