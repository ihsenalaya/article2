set -euo pipefail
cd "$X"
exec 9>"$D/runtimeguard-s.lock"
flock -n 9
test ! -f "$R/epoch"
test -f "$PRIVOLD/finished"
test ! -f "$R/guard-ready"
for s in guard progress;do
 nohup setsid bash "$R/$s.sh" 9>&- >"$R/$s.log" 2>&1 </dev/null & echo $! >"$R/$s.pid"
done
sleep 2
for s in guard progress;do test -f "$R/$s-ready";kill -0 "$(cat "$R/$s.pid")";done
python3 -Bu tooling/session.py reserve
cd "$D"
python3 -Bu "$R/power.py" start
python3 -Bu - <<'PY'
from prepare import *
with cf.ThreadPoolExecutor(3) as pool:list(pool.map(B.wait,[PILOT,CONTROL,WORKERS[0]]))
log('SSH ready')
PY
for i in {1..25};do ./admin get --raw=/readyz 2>/dev/null | grep -q "^ok" && break;sleep 4;done
./admin wait --for=condition=Ready node/runtimeguard-worker-a node/runtimeguard-control-plane --timeout=120s
cd "$X"
python3 -Bu setup.py stage
bash "$R/checkpoint.sh" 'reservation and environment'
echo stage-ready
