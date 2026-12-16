set -eu
cd "$X"
exec 7>"$R/release.lock"
flock -n 7
if test -f "$R/finished"; then exit 0; fi
if test -f "$R/series.pid" && kill -0 "$(cat "$R/series.pid")" 2>/dev/null; then echo 'series active';exit 2;fi
if ! test -f restored.json; then python3 -Bu setup.py restore; fi
python3 -B - <<'PY'
from setup import *
assert not kub('get runtimeclass rgstartup --ignore-not-found -o name').strip()
assert ssh(worker,'test ! -e /opt/rg-s && test ! -e /run/rg-s && systemctl is-active containerd').stdout.strip()==b'active'
assert identity()['image']==original['agent']
assert not kub('get runtimesecuritypolicies -A -o name').strip()
if not (here/'restore-check.json').exists():
    write(here/'restore-check.json',dict(utc=time.time_ns(),clean=clean(),runtime='active',runtimeclass=False,agent=identity()))
PY
cd "$D"; python3 -Bu "$R/power.py" stop
