#!/usr/bin/env bash
# No network, Azure access, scheduling or VM operations.
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
(cd .. && sha256sum --quiet -c SHA256SUMS)
python3 -B test_bounds.py
tmp=$(mktemp -d)
echo "Replay directory $tmp"
python3 -B archive.py unpack raw "$tmp/input"
python3 -B analyze.py "$tmp/input" "$tmp/analysis"
python3 -B report.py "$tmp/input" "$tmp/analysis" records
for f in analysis/*.json analysis/*.csv; do
    cmp "$f" "$tmp/$f"
done
cmp <(gzip -dc analysis/events.csv.gz) <(gzip -dc "$tmp/analysis/events.csv.gz")
cmp records/validated.json "$tmp/analysis/validation.json"
python3 -B ../../scripts/replay_private_clocks.py \
    --record ../../azure/qualification-20261209/protected-load-20261209T2108Z/private-clock-brackets.json \
    --out "$tmp/december09.json"
cmp "$tmp/december09.json" ../../azure/qualification-20261209/protected-load-20261209T2108Z/private-clock-summary.json
echo "TQ1, pilot replays, per-event intervals and December 9 reference agree."
