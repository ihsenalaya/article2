set -euo pipefail
exec 8>"$R/export.lock"
flock 8
cd "$X"
python3 -B - <<'PY'
import os,subprocess as sp,json
from pathlib import Path
r=Path(os.environ['R'])
items=[]
for k in 'reservation.json enrolled.json runtime.json keys.json socket-maintenance.jsonl pilots.jsonl qualified.json freeze.sha256 restored.json restore-check.json power.json status.json HOLD.json'.split():
 if Path(k).is_file():items.append(k)
for group in ('controls','calibration','challenges','records'):
 for f in Path(group).glob('*/custody.json'):
    d=f.parent
    if group=='records' and not (Path('analysis')/d.name/'result.json').exists() and not Path('HOLD.json').exists():continue
    if not sp.check_output(['git','ls-files','--',str(f)]).strip():items.append(str(d))
for p in Path('analysis').glob('*/result.json'):
 if not sp.check_output(['git','ls-files','--',str(p)]).strip():items.append(str(p.parent))
if Path('held').exists():items.append('held')
if Path('ledger.jsonl').is_file():items.append('ledger.jsonl')
if items:sp.run(['python3','-B',r/'stagepub.py',*items],check=True)
PY
bash "$R/publish.sh" "S-R2: $1"
