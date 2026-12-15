#!/usr/bin/env bash
# Offline analysis only. A first Go build may fetch dependencies.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
campaign=$(cd "$here/../../.." && pwd)
repo=$(cd "$campaign/../.." && pwd)
plan="$campaign/protocol/P00-R1-20261215"
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
unset PYTHONPATH PYTHONOPTIMIZE
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
(cd "$plan" && sha256sum --quiet -c SHA256SUMS)
(cd "$here" && sha256sum --quiet -c SHA256SUMS)
python3 -B "$plan/plan.py" --check
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
(cd "$repo/operator" && go build -o "$tmp/verify-evidence" ./cmd/verify-evidence)
(cd "$repo/ebpf-agent" && go build -o "$tmp/client" "$here/client.go")
python3 -B "$here/smoke.py" "$tmp/client"
python3 -B "$here/test_analysis.py" "$tmp/verify-evidence"
python3 -B "$here/analyze.py" "$tmp/verify-evidence" "$tmp/result"
python3 -B "$here/figure.py" "$tmp/result"
for result in "$here"/analysis/*.{json,csv}; do
    cmp "$result" "$tmp/result/$(basename "$result")"
done
echo 'Checksums, controls and reconstructed JSON and CSV files passed.'
