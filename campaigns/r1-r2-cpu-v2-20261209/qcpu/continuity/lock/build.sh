#!/usr/bin/env bash
# Build the isolated init process from the frozen source plus this test driver.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -e "$1")
test -z "$(ls -A "$out")"
git archive 1da5ef67c206fa003764fdded601aa2b0839d746 operator ebpf-agent | tar -C "$out" -xf -
cd "$out"
echo 'a2345d13d0629cfa2e3724b2cc48d454ca866576aecfeff228dcbf5238e12d16  ebpf-agent/internal/bpfobjs/agent_x86_bpfel.o' | sha256sum -c -
mkdir guest ebpf-agent/cmd/qcpu-lock
cp "$here/main.go" ebpf-agent/cmd/qcpu-lock/
(cd ebpf-agent && CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -p=4 -trimpath -o ../guest/lock ./cmd/qcpu-lock)
echo 'd6d4bc4770e195deab73b3c53b869860cb3e92ec4411eea1a595d0e21ab6838a  guest/lock' | sha256sum -c -
