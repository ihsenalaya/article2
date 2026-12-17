#!/usr/bin/env bash
# No resource provider calls. No publication transport. Credentials are unnecessary.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 GIT_ALLOW_PROTOCOL=file GOPROXY=off PIP_NO_INDEX=1 MPLBACKEND=Agg
unset PYTHONPATH PYTHONOPTIMIZE RG_DISPOSABLE_GUEST RUNTIME_GUARD_KERNEL_TESTS
cd "$(dirname "$0")"
a=$PWD
r="$a/../../experiments/S/S00-R2-20261216"
n="$a/../S00-R2-20261216"
tmp=$(mktemp -d)
export MPLCONFIGDIR="$tmp/mpl"
echo "Local test logs in $tmp"
run() {
  local name=$1
  shift
  local code=0
  "$@" >"$tmp/$name.log" 2>&1 || code=$?
  echo "$code" >"$tmp/$name.exit"
  printf '%s exit=%s\n' "$name" "$code"
  if ((code)); then tail -20 "$tmp/$name.log";exit "$code";fi
}
if [[ ${1:-} != --record ]];then sha256sum --quiet -c SHA256SUMS;fi
run invariants python3 -B check_invariants.py
cmp "$tmp/invariants.log" checks/invariants.json
run protocol python3 -B plan.py
cmp "$tmp/protocol.log" manifest.json
run budget python3 -B estimate.py
cmp "$tmp/budget.log" budget.json
run roster python3 -B roster.py --check
run clocks python3 -B clock_review.py
cmp "$tmp/clocks.log" checks/clock-report.json
run regression python3 -B -m unittest -v test_offline test_more test_schema test_clock test_segments test_namespace test_nonevaluable
run fallback python3 -B semantics.py
cmp "$tmp/fallback.log" checks/semantics.log
run crosscheck python3 -B crosscheck.py "$r"
run sc09 python3 -B forensic.py "$tmp/detail"
run offline python3 -B replay.py "$tmp/archival"
run generated-replay python3 -B generated_test.py
if [[ ${1:-} == --record ]];then
    cp "$tmp/regression.log" checks/
    for k in crosscheck sc09 offline generated-replay;do cp "$tmp/$k.log" "checks/$k.json";done
    cp "$tmp/detail/"* "$tmp/archival/"* checks/
    for log in "$tmp/"*.exit;do echo "$(basename "$log" .exit) $(cat "$log")";done >checks/replay-exits.txt
else
    for k in crosscheck sc09 offline generated-replay;do cmp "$tmp/$k.log" "checks/$k.json";done
    for f in "$tmp/detail/"* "$tmp/archival/"*;do cmp "$f" "checks/$(basename "$f")";done
    cd "$(git -C "$a" rev-parse --show-toplevel)"
    c=campaigns/r1-r2-cpu-v2-20261209
    run reproduce bash "$c/experiments/S/S00-R2-20261216/audit/reproduce.sh"
    run history bash "$c/protocol/S00-R2-20261216/run_offline.sh"
    if [[ ${1:-} == --all ]];then
        run rebuild bash "$a/build_local.sh"
        run images python3 -B -c "import sys;sys.path.insert(0,sys.argv[1]);from integrity import artifacts;artifacts()" "$n"
        cmp "$tmp/images.log" "$a/../S00-R3-20261216-A3-02/checks/docker.log"
        run payloads python3 -B "$n/payloads.py"
        cmp "$tmp/payloads.log" "$a/../S00-R3-20261216-A3-02/checks/payloads.log"
    fi
    cd "$a"
    sha256sum --quiet -c SHA256SUMS
fi
echo 'Offline checks only. Zero new pilots and zero formal starts.'
