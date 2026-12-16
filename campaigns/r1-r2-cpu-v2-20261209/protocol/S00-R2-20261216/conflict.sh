#!/usr/bin/env bash
# Run only in two temporary, test-only trees. No live kernel or Kubernetes writes.
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
unset RUNTIME_GUARD_KERNEL_TESTS RG_DISPOSABLE_GUEST
n=$(cd "$(dirname "$0")" && pwd)
x=$(realpath "$n/../../experiments/S/S00-R1-20261216-Q2")
export S063_POLICY="$x/records/S-063/P-active.json"
base=$(mktemp -d)
for v in fixes followup;do
  mkdir "$base/$v"
  cp -a "$1/baseline" "$base/$v/"
  cd "$base/$v"
  python3 -B "$x/fixes/apply.py" "$PWD/baseline"
  gofmt -w baseline/ebpf-agent/cmd/agent/main.go
  export EXPECT_Q2_LEAK=1
  if test "$v" = followup;then
    python3 -B "$x/followup/apply.py" "$PWD/baseline"
    gofmt -w baseline/ebpf-agent/cmd/agent/main.go
    export EXPECT_Q2_LEAK=0
  fi
  cd baseline/ebpf-agent
  cp "$n/conflict_test.go.in" cmd/agent/conflict_test.go
  sed -i -E '/^func (reconcileOnce|revokeTrackedPolicyLocked)\(/s/bpfAgent \*loader.Agent/bpfAgent simulatedMaps/' cmd/agent/main.go
  echo "$v"
  go test -count=1 -run '^TestReplayS063$' -v ./cmd/agent
done
