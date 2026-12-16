#!/usr/bin/env bash
# Replay only. This command never contacts the cluster or reads a private key.
set -euo pipefail
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
unset PYTHONPATH PYTHONOPTIMIZE
here=$(cd "$(dirname "$0")" && pwd)
c=$(cd "$here/../../.." && pwd)
repo=$(cd "$c/../.." && pwd)
plan="$c/protocol/T00-R1-20261216"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
(cd "$plan"; sha256sum --quiet -c SHA256SUMS; sha256sum --quiet -c acquisition.sha256; python3 -B plan.py --check)
(cd "$here"; sha256sum --quiet -c SHA256SUMS; sha256sum --quiet -c qualification.sha256)
mkdir "$tmp/images"
(cd "$repo/ebpf-agent"; go build -o "$tmp/images/agent" ./cmd/agent; go build -o "$tmp/client" "$here/client.go"; go test -count=1 -run TestLocalNodeKeys ./cmd/agent)
(cd "$repo/operator"; for b in manager collect-evidence gen-keypair mint-test-decision verify-evidence perf-workload;do
  p=./cmd/$b; if test "$b" = manager;then p=./cmd;fi
  go build -o "$tmp/images/$b" "$p"
done; go build -o "$tmp/witness" "$here/witness.go")
(cd "$tmp"; sha256sum --quiet -c "$plan/checks/tools.sha256"; sha256sum --quiet -c "$plan/checks/binaries.sha256")
python3 -B "$here/history.py" | cmp - "$plan/checks/history.json"
python3 -B "$here/qualify_pilots.py" "$tmp/images/verify-evidence"
python3 -B "$here/analyze.py" "$tmp/images/verify-evidence" "$tmp/analysis"
python3 -B "$here/complete.py" "$tmp/analysis" "$tmp/images/verify-evidence"
python3 -B "$here/figure.py" "$tmp/analysis"
diff -qr "$tmp/analysis" "$here/analysis"
echo 'Verified original receipts, public evidence, live verifier outputs, C3 records, counts, timing and figures.'
