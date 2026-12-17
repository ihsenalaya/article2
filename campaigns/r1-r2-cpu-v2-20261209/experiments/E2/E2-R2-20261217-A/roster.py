"""E2 roster. 200 policies applied PER_POD at a time on 20 Pods, five Pods per block, in the frozen order of `slots.csv`.

A slot is one Pod. Its policies are numbered `first_policy .. first_policy+count-1` in the seeded generator (e2model.py). The calibration
slots EP-01..EP-03 of `pilot.csv` use policy numbers from 1001 and are never counted."""
from pathlib import Path
import csv,json,hashlib,sys
FAMILY='E2-R1-20261217'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('revision',)
MODES=('watch-10000',)      # the agent configuration of the revision (irrelevant to the decisions, fixed for the whole series)
FIELDS=('slot','block','version','condition','mode','first_policy','count')
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def roster():
    return [dict(r,unit='B-%02d'%int(r['block']),member=i%5+1,poll_ms='',watch='') for i,r in enumerate(_rows('slots.csv'))]
def pilots():
    return [dict(r,unit='EP',member=i+1,poll_ms='',watch='') for i,r in enumerate(_rows('pilot.csv'))]
def units():
    return [dict(unit='B-%02d'%b,kind='block',concurrency=1,size=5) for b in range(1,5)]
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def check():
    import e2model,rcfg
    rows=roster()
    assert len(rows)==rcfg.POLICIES//rcfg.PER_POD and [r['slot'] for r in rows]==['E2-%03d'%i for i in range(1,len(rows)+1)],'roster order'
    seen=[]
    for r in rows:
        assert r['version']=='revision' and r['condition']=='watch-10000' and r['mode']=='enforce','row '+r['slot']
        seen+=list(range(int(r['first_policy']),int(r['first_policy'])+int(r['count'])))
    assert seen==list(range(1,rcfg.POLICIES+1)),'every policy once, in order'
    assert all(int(r['count'])==rcfg.PER_POD for r in rows)
    for b in range(1,rcfg.UNITS+1):
        assert [int(r['block']) for r in rows[rcfg.PODS_PER_UNIT*(b-1):rcfg.PODS_PER_UNIT*b]]==[b]*rcfg.PODS_PER_UNIT,'block number'
    for r in pilots():
        assert r['formal']=='0' and int(r['first_policy'])>=1001,'pilot is formal'
    assert len(pilots())==3
    return len(rows)
def generate():
    """slots.csv and pilot.csv in the order fixed here, for the protocol directory."""
    import rcfg
    out=[]
    for i in range(rcfg.POLICIES//rcfg.PER_POD):
        out.append(dict(slot='E2-%03d'%(i+1),block=i//rcfg.PODS_PER_UNIT+1,version='revision',condition='watch-10000',mode='enforce',first_policy=i*rcfg.PER_POD+1,count=rcfg.PER_POD))
    return out
if __name__=='__main__':
    if '--check' in sys.argv:print('%d planned slots in %d blocks, no measurements'%(check(),len(units())))
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in generate():w.writerow([r[k] for k in FIELDS])
