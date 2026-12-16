#!/usr/bin/env bash
# No network deployment. Use a Linux checkout with LF line endings and cached dependencies.
set -euo pipefail
umask 077
unset PYTHONPATH PYTHONOPTIMIZE
n=$(cd "$(dirname "$0")" && pwd)
cd "$n"
f=../S00-R1-20261216
x=../../experiments/S/S00-R1-20261216-Q2
tmp=$(mktemp -d)
sha256sum --quiet -c SHA256SUMS
(cd "$f" && sha256sum --quiet -c SHA256SUMS)
python3 -B roster.py --check
python3 -B -m unittest -v test_r2 test_release test_budget test_hold
python3 -B estimate.py > "$tmp/budget.json"
cmp "$tmp/budget.json" checks/budget.json
python3 -B rehearsal.py
python3 -B analysis_s.py "$tmp/one"
python3 -B analysis_s.py "$tmp/two"
diff -qr "$tmp/one" "$tmp/two"
python3 -B replay.py >"$tmp/history.json"
cmp "$tmp/history.json" checks/history.json
(cd "$x" && python3 -B review.py)
if [[ ${1:-} == --build ]];then
    python3 -B integrity.py "${2:?private directive required}"
    python3 -B payloads.py > "$tmp/payloads.log"
    cmp "$tmp/payloads.log" checks/payloads.log
    mkdir "$tmp/all"
    bash "$f/build.sh" "$tmp/all"
    cmp "$tmp/all/binaries.sha256" "$f/checks/binaries.sha256"
    bash "$x/followup/rebuild.sh"
    bash conflict.sh "$tmp/all"
    timeout 45 unshare -Urn python3 -B loopback.py "$tmp/all/bin/common-probe" "$tmp/wire"
fi
echo 'Offline checks passed. No new formal acquisitions.'
