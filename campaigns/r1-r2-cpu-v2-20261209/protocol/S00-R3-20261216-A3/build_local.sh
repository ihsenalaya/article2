#!/usr/bin/env bash
set -euo pipefail
export GOPROXY=off GOWORK=off GOTOOLCHAIN=local GIT_ALLOW_PROTOCOL=file
unset RUNTIME_GUARD_KERNEL_TESTS RG_DISPOSABLE_GUEST
a=$(cd "$(dirname "$0")" && pwd)
n="$a/../S00-R2-20261216"
f="$a/../S00-R1-20261216"
q="$a/../../experiments/S/S00-R1-20261216-Q2"
tmp=$(mktemp -d)
mkdir "$tmp/all"
bash "$f/build.sh" "$tmp/all"
cmp "$tmp/all/binaries.sha256" "$f/checks/binaries.sha256"
cat "$tmp/all/binaries.sha256"
bash "$q/followup/rebuild.sh"
bash "$n/conflict.sh" "$tmp/all"
