#!/usr/bin/env bash
# Read-only offline checks of the frozen roster, two pilots and all formal records.
set -euo pipefail
unset PYTHONOPTIMIZE PYTHONPATH
here=$(cd "$(dirname "$0")" && pwd)
campaign=$(cd "$here/../../.." && pwd)
root=$(cd "$campaign/../.." && pwd)
plan="$campaign/protocol/P00-R3-20261215"
(cd "$plan" && sha256sum --quiet -c acquisition.sha256)
bash "$here/reproduce.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export QCPU_BIN="$tmp" CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
(cd "$root/operator" && go build -o "$tmp/verify-evidence" ./cmd/verify-evidence)
(cd "$root/ebpf-agent" && go build -o "$tmp/agent" ./cmd/agent)
(cd "$root/operator" && go build -o "$tmp/manager" ./cmd)
for name in agent manager verify-evidence; do
    test "$(sha256sum "$tmp/$name" | cut -d' ' -f1)" = "$(awk -v path="images/$name" '$2==path {print $1}' "$plan/checks/binaries.sha256")"
done
test -e "$here/qualified.json"
python3 -B "$here/qualify_pilots.py"
python3 -B "$here/crosscheck.py" "$tmp/verify-evidence" "$here/analysis" "$tmp/verification"
python3 -B "$here/tables.py" "$here/analysis" "$tmp/verification"
python3 -B "$here/diagnostics.py" "$here/analysis" "$tmp/verification"
mkdir "$tmp/figures"
cp "$here/analysis/trials.csv" "$tmp/figures/"
bash "$here/render.sh" "$tmp/figures"
for filename in proportions.csv policy-outcomes.png policy-outcomes.pdf policy-outcomes.svg; do
    cmp "$here/analysis/$filename" "$tmp/figures/$filename"
done
diff -qr "$here/verification" "$tmp/verification"
echo 'Verified both pilots, digest reconstruction, controls, tables and timing.'
python3 -B "$here/check_receipts.py"
