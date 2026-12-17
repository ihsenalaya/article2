#!/usr/bin/env bash
# Linux amd64. No network, root, workload, attestation service or hardware required.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
cd "$root"
export PYTHONDONTWRITEBYTECODE=1 GOWORK=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOFLAGS='-mod=readonly -p=2 -buildvcs=false' GOMAXPROCS=2
export R5_RUNTIME_PATH="$here/../H100-R5-20261217/runtime.py"
R5_RUNTIME_PATH=$(realpath "$R5_RUNTIME_PATH")
python3 -B "$here/replay.py"
python3 -B "$here/test_stage_bundle.py"
(cd "$here/r8-assignment" && python3 -B -m unittest -v test_assignment)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -R "$here/k3s-r7" "$work/k3s-r7"
(
 cd "$work/k3s-r7"
 python3 -I -B prepare.py --verify
 python3 -B -m unittest -v test_r7
 go run check_template.go
)
object=ebpf-agent/internal/bpfobjs/agent_x86_bpfel.o
echo "b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83  $object" | sha256sum -c -
for suite in lsm device assignment-r7; do
 cp -R "$here/$suite" "$work/$suite"
 if [[ "$suite" != assignment-r7 ]]; then cp "$object" "$work/$suite/"; fi
 (cd "$work/$suite" && go test -count=1 -v .)
done

(
 cd "$here/../HCPU-Trust-20261217/platform"
 go test -count=1 -v ./...
 go test -count=1 -v "$here/../H100-R5-20261217/assignment.go" "$here/../H100-R5-20261217/assignment_test.go"
)
