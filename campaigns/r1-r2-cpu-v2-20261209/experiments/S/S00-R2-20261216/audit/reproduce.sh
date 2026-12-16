#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH PYTHONOPTIMIZE
out=$(mktemp -d)
echo "Replay directory $out"
sha256sum --quiet -c SHA256SUMS
(cd ../../../protocol/S00-R2-20261216 && sha256sum --quiet -c SHA256SUMS)
python3 -B audit/replay.py "$out"
python3 -B audit/diagnostic.py "$out" >"$out/first.log"
cmp "$out/first.log" audit/initial-linkage.log
python3 -B audit/local.py "$out" >"$out/local-counts.json"
cmp "$out/local-counts.json" audit/local-counts.json
for file in controls.csv fixtures.csv summary.json local.csv joins.csv;do
    cmp "audit/results/$file" "$out/$file"
done
python3 -B audit/next/test_next.py
echo 'Qualification evidence reproduced. SC09 incomplete. Zero formal trials.'
