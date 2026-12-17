"""S8 roster (R2.8). Revision agent only, no launcher, enforce mode, 20 ms probe cadence.

Units, in this fixed order:
  D-01..D-20  one block of three sequential starts, delays 50, 250 and 1000 ms in a hashed order
  C-01..C-10  one series whose Pods are created together; 5 series of 10 Pods and 5 of 50 Pods,
              the two levels alternating in a hashed order inside each pair
The 20 starts at delay 0 and the 5 starts at concurrency 1 are the reused S1 starts of the
S00-R4-20261216-H series (see reuse.csv); they are not part of this roster.
"""
from pathlib import Path
import csv,hashlib,io,sys
FAMILY='S8-R1-20261217'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
SEED=FAMILY+'/balanced-v1'
DELAYS=(50,250,1000)
FIELDS=('slot','unit','kind','stratum','delay_ms','concurrency','member','version','condition','launcher','launcher_poll_ms','mode','probe_period_ms')
def _h(*parts):return hashlib.sha256('/'.join(map(str,parts)).encode()).digest()
def units():
    out=[dict(unit=f'D-{k:02d}',kind='delay',concurrency=1,size=3) for k in range(1,21)]
    levels=[]
    for k in range(1,6):levels+=sorted((10,50),key=lambda c:_h(SEED,'pair',k,c))
    out+=[dict(unit=f'C-{i:02d}',kind='series',concurrency=c,size=c) for i,c in enumerate(levels,1)]
    return out
def roster():
    rows=[]
    for u in units():
        if u['kind']=='delay':
            members=[(d,'delay_%d'%d) for d in sorted(DELAYS,key=lambda d:_h(SEED,u['unit'],d))]
        else:
            members=[(0,'conc_%d'%u['concurrency'])]*u['size']
        for i,(delay,stratum) in enumerate(members,1):
            rows.append(dict(slot=f'S8-{len(rows)+1:03d}',unit=u['unit'],kind=u['kind'],stratum=stratum,delay_ms=delay,
                concurrency=u['concurrency'],member=i,version='revision',condition='S1',launcher=0,launcher_poll_ms='NA',
                mode='enforce',probe_period_ms=20))
    return rows
def by_unit(rows=None):
    out={}
    for r in rows or roster():out.setdefault(r['unit'],[]).append(r)
    return out
def render():
    f=io.StringIO()
    w=csv.DictWriter(f,fieldnames=FIELDS,lineterminator='\n')
    w.writeheader();w.writerows(roster())
    return f.getvalue()
def strata(rows=None):
    out={}
    for r in rows or roster():out[r['stratum']]=out.get(r['stratum'],0)+1
    return out
if __name__=='__main__':
    if '--check' in sys.argv:
        assert (HERE/'slots.csv').read_bytes()==render().encode()
        rows=roster()
        assert len(rows)==360 and len({r['slot'] for r in rows})==360
        assert strata(rows)=={'delay_50':20,'delay_250':20,'delay_1000':20,'conc_10':50,'conc_50':250},strata(rows)
        assert len(units())==30
        print('360 planned starts in 30 units, no measurements')
    else:sys.stdout.write(render())
