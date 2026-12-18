#!/bin/bash
# Linux CPU only. The output must be outside the repository.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
e="$repo/campaigns/r1-r2-cpu-v2-20261209/experiments/HCPU/H100-install-20261218-A4"
out=$(realpath -m "$1")
[[ ! -e "$out" && "$out" != "$repo" && "$out" != "$repo/"* ]]
mkdir "$out"
export PYTHONDONTWRITEBYTECODE=1 GOWORK=off GOPROXY=off GOTELEMETRY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=540MiB
python3 -IB "$here/test_offline.py" 2>&1 |tee "$out/python.log"
python3 -IB "$here/stage_controller.py" "$out/controller"
if [[ $# -ge 2 ]]; then
 obj=$(realpath "$2")
else
 DEST="$out/bpf" bash "$here/../H100-activation-20261218-A3/build_bpf.sh"
 obj="$out/bpf/agent_x86_bpfel.o"
fi
python3 -IB "$here/build.py" "$out/agent" "$obj" 2>&1 |tee "$out/native.log"
cmp "$e/build.json" "$out/agent/build.json"
(
 cd "$out/agent/ebpf-agent"
 go test -p 2 -count=1 -v -mod=readonly ./internal/loader ./cmd/agent -run 'Test(RetireDeny|GPUClose|GPUReassigned|GPURetainsSandbox|ReportCapture|ReportReject)$'
) |tee "$out/focused.log"
! grep -q 'SKIP' "$out/focused.log"
test "$(grep -c '^--- PASS: Test' "$out/focused.log")" = 6
echo "Build matches. No cloud contact or workload launch."
