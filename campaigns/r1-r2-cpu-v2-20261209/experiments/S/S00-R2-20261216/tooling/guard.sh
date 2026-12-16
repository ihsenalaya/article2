set -eu
cd "$D"
exec 6>"$R/guard.lock"
flock -n 6
touch "$R/guard-ready"
while ! test -s "$R/epoch"; do sleep 1;done
until test "$(date +%s)" -ge "$(($(cat "$R/epoch")+16440))";do
 test ! -f "$R/finished" || exit 0
 sleep 6
done
if ! test -f "$X/restored.json" && test -f "$R/host-owned";then timeout 240 python3 -Bu "$X/setup.py" restore || true;fi
until test -f "$R/finished" || timeout 230 python3 -Bu "$R/power.py" stop;do sleep 12;done
