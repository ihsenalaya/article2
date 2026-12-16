#!/usr/bin/env bash
# Read from a full clone. No Azure operations, network builds or image publication.
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
unset RUNTIME_GUARD_KERNEL_TESTS RG_DISPOSABLE_GUEST
q=$(cd "$(dirname "$0")/.." && pwd -P)
repo=$(git -C "$q" rev-parse --show-toplevel)
f="$q/../../../protocol/S00-R1-20261216"
out=$(mktemp -d)
cd "$out"
mkdir baseline revision
orig=bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4
test "$(git -C "$repo" rev-parse 'refs/tags/v1.0.0^{commit}')" = "$orig"
git -C "$repo" archive "$orig" operator ebpf-agent |tar -xf - -C baseline
git -C "$repo" archive 5161f7c6979f37245fca8cea7813a7b158d8e0fa operator ebpf-agent |tar -xf - -C revision
python3 -B "$f/instrument.py" "$out"
go version
for stage in fixes followup;do
  src=baseline/ebpf-agent/cmd/agent/main.go
  cp "$src" before.go
  python3 -B "$q/$stage/apply.py" "$out/baseline"
  gofmt -w "$src"
  diff -U0 --label a/cmd/agent/main.go --label b/cmd/agent/main.go before.go "$src" > change.diff || test $? = 1
  cmp "$q/$stage/main.diff" change.diff
  (cd baseline/ebpf-agent
   go test -count=1 ./cmd/agent ./internal/{cgroupmap,loader,policy,trustverify}
   go build -o "$out/agent" ./cmd/agent)
  grep -E '^[0-9a-f]{64}  agent$' "$q/$stage/build.log" | sha256sum -c -
  sha256sum agent
done
