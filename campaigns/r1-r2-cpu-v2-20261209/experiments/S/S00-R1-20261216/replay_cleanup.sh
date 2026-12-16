#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
tmp=$(mktemp -d)
unset RG_DISPOSABLE_GUEST RUNTIME_GUARD_KERNEL_TESTS
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath' GOWORK=off GOPROXY=off GOTOOLCHAIN=local
git -C "$(git rev-parse --show-toplevel)" archive 5161f7c6979f37245fca8cea7813a7b158d8e0fa operator ebpf-agent | tar xf - -C "$tmp"
cd "$tmp/ebpf-agent"
cp "$here/pilot07_test.go.in" cmd/agent/pilot07_test.go
go test -count=1 -v -run '^TestLeafCleanup' ./cmd/agent | tee "$tmp/status"
grep -q '^--- PASS: TestLeafCleanupS07Sequence ' "$tmp/status"
