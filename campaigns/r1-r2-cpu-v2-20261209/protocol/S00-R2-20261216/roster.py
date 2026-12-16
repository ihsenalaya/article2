"""Generate or check the proposed roster. No APIs, workloads or measurements."""
from pathlib import Path
import csv,hashlib,io,itertools,json,sys
HERE=Path(__file__).resolve().parent
SEED=HERE.name+'/balanced-v1'
VERSIONS=('baseline','revision')
def roster():
    rows=[]
    for block in range(1,31):
        arms=list(itertools.product(VERSIONS,['S1','S2']))
        arms.sort(key=lambda c:hashlib.sha256(f'{SEED}/{block}/{c[0]}/{c[1]}'.encode()).digest())
        for version,case in arms:
            rows.append(dict(slot=f'SR2-{len(rows)+1:03d}',block=block,version=version,condition=case,launcher=int(case=='S2'),
                 launcher_poll_ms=100 if case=='S2' else 'NA',mode='enforce',probe_period_ms=20,delay_ms=0,concurrency=1,
                 s8_candidate=f'{version}-zero-{block:02d}' if case=='S1' and block<=20 else 'NA'))
    return rows
def render():
    f=io.StringIO()
    rows=roster()
    w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return f.getvalue()
if __name__=='__main__':
    if '--check' in sys.argv:
        assert (HERE/'slots.csv').read_bytes()==render().encode()
        assert len({r['slot'] for r in roster()})==120
        print('120 planned slots, no measurements')
    else:sys.stdout.write(render())
