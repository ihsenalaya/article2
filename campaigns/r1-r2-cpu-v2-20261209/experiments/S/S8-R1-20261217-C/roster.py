"""S8 complement roster (R2.8). Revision agent only, no launcher, enforce mode, 20 ms probe cadence.

This series adds starts to the 360 planned in S8-R1-20261217-A and -B so that every stratum reaches its planned number of
evaluable starts. The units are listed in `topup.json` of the protocol directory (frozen with it): a delay unit holds the listed
delays, in the hashed order of the original roster; a series unit creates its Pods together. Slots continue the numbering of the
original roster from S8-361. The reused starts are those of the original protocol and are not repeated here.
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
FIRST_SLOT=361
def topup():
    import json
    return json.loads((HERE/'topup.json').read_text())['units']
def units():
    out=[]
    for u in topup():
        if u['kind']=='delay':out.append(dict(unit=u['unit'],kind='delay',concurrency=1,size=len(u.get('delays',DELAYS)),delays=tuple(u.get('delays',DELAYS))))
        else:out.append(dict(unit=u['unit'],kind='series',concurrency=u['concurrency'],size=u['concurrency']))
    return out
def roster():
    rows=[]
    for u in units():
        if u['kind']=='delay':
            members=[(d,'delay_%d'%d) for d in sorted(u['delays'],key=lambda d:_h(SEED,u['unit'],d))]
        else:
            members=[(0,'conc_%d'%u['concurrency'])]*u['size']
        for i,(delay,stratum) in enumerate(members,1):
            rows.append(dict(slot=f'S8-{FIRST_SLOT+len(rows):03d}',unit=u['unit'],kind=u['kind'],stratum=stratum,delay_ms=delay,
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
        assert len({r['slot'] for r in rows})==len(rows) and rows[0]['slot']=='S8-361'
        assert [u['unit'] for u in units()]==[u['unit'] for u in topup()]
        print(len(rows),'planned complement starts in',len(units()),'units, no measurements')
    else:sys.stdout.write(render())
