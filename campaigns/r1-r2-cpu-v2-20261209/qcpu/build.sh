#!/usr/bin/env bash
# Run in a fresh private directory created outside the checkout.
set -euo pipefail
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
src=1da5ef67c206fa003764fdded601aa2b0839d746
out=$(realpath -e "$1")
test -z "$(ls -A "$out")"
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
git archive "$src" operator ebpf-agent | tar -x -C "$out"
cd "$out"
mkdir images
(cd ebpf-agent && go build -o ../images/agent ./cmd/agent)
(cd operator
for b in manager collect-evidence gen-keypair mint-test-decision verify-evidence perf-workload; do
    p=./cmd/$b
    if [ "$b" = manager ]; then p=./cmd; fi
    go build -o ../images/"$b" "$p"
done)
sha256sum images/* > binaries.sha256
