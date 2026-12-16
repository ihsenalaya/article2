#!/usr/bin/env bash
# Offline only. Supply a new, empty private directory outside the repository.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(git -C "$here" rev-parse --show-toplevel)
out=$(realpath -e "${1:?empty scratch directory required}")
test -d "$out" && test -z "$(ls -A "$out")" || exit 2
case "$out/" in "$repo/"*|//) exit 2;; esac
unset RG_DISPOSABLE_GUEST RUNTIME_GUARD_KERNEL_TESTS
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath' GOWORK=off GOPROXY=off GOTOOLCHAIN=local
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
go version
cd "$out"
mkdir baseline revision bin
git -C "$repo" archive bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4 operator ebpf-agent | tar -xf - -C baseline
git -C "$repo" archive 5161f7c6979f37245fca8cea7813a7b158d8e0fa operator ebpf-agent | tar -xf - -C revision
python3 -B "$here/instrument.py" "$out"
for v in baseline revision; do
  (cd "$v/ebpf-agent"
   go test -count=1 ./cmd/agent ./internal/{cgroupmap,loader,policy,trustverify}
   go build -o "$out/bin/$v-agent" ./cmd/agent
   if [ "$v" = revision ]; then
      go test -v -count=1 -run '^Test(StartupRequiresFreshAppliedLeaf|RejectInvalidState|WrongBinding)$' ./cmd/agent ./cmd/startup-hook | tee "$out/targeted.log"
      for name in StartupRequiresFreshAppliedLeaf RejectInvalidState WrongBinding; do
         grep -q "^--- PASS: Test$name " "$out/targeted.log"
      done
      go build -o "$out/bin/revision-hook" ./cmd/startup-hook
      go build -o "$out/bin/common-probe" ./cmd/startup-probe
   fi)
  (cd "$v/operator"
   go test -count=1 ./cmd/runtime-guard-launcher ./cmd/verify-evidence
   for name in manager runtime-guard-launcher verify-evidence mint-test-decision; do
     package=./cmd/$name
     if [ "$name" = manager ]; then package=./cmd; fi
     go build -o "$out/bin/$v-$name" "$package"
   done)
done
(cd bin; sha256sum * | tee ../binaries.sha256)
