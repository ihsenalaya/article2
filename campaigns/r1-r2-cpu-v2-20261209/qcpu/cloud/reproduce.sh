#!/usr/bin/env bash
# Run from a checkout that includes the frozen source commit.
set -euo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
C=campaigns/r1-r2-cpu-v2-20261209
Q=$C/qcpu
T=$(mktemp -d)
echo "Temporary build directory $T"
(cd "$Q" && sha256sum --quiet -c SHA256SUMS)
bash "$Q/cloud/tools.sh" "$T"
python3 -B "$Q/test_controls.py"
python3 -B "$Q/replay.py" "$T/images/verify-evidence" > "$T/local.json"
cmp "$T/local.json" "$Q/local/replay.json"
(cd "$C/formal/block1-direct-a1/analysis" && sha256sum --quiet -c "$OLDPWD/$Q/local/frozen-replay.sha256")
python3 -B "$Q/cloud/check_lab.py"
python3 -B "$Q/cloud/analyze.py" "$T/images/verify-evidence" "$Q/cloud/records/run-02" > "$T/result.json"
cmp "$T/result.json" "$Q/cloud/records/result.json"
python3 -B "$Q/recovery/test_recovery.py"
python3 -B "$Q/recovery/replay.py" "$Q/recovery/run-01" > "$T/recovery.json"
cmp "$T/recovery.json" "$Q/recovery/result.json"
echo "Local, Azure and recovery QCPU replay matched."
