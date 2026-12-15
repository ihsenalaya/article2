#!/usr/bin/env bash
# Full computation replay with no VM or publication. Run from a complete clone.
set -euo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
Q=campaigns/r1-r2-cpu-v2-20261209/qcpu
A=$Q/continuity
bash "$Q/cloud/reproduce.sh"
tmp=$(mktemp -d)
mkdir "$tmp/build"
bash "$A/lock/build.sh" "$tmp/build"
for input in attempt-02 reproduction; do
    python3 -B "$A/lock/check.py" "$A/lock/$input.jsonl" >"$tmp/$input.json"
    cmp "$tmp/$input.json" "$A/lock/result.json"
done
python3 -B "$A/test_controls.py"
python3 -B "$A/verify_time.py" >"$tmp/time.json"
cmp "$tmp/time.json" "$A/time.json"
python3 -B "$A/clocks.py" >"$tmp/clocks.json"
cmp "$tmp/clocks.json" "$A/clocks.json"
echo "QCPU lock, receipts and elapsed-time checks matched."
