"""B1 roster. A slot is one Pod and one load (see b1model). Units group the slots that follow each other without any change of the bench (no configuration switch here: one agent, one mode):
 U<nn> units of at most UNIT_SLOTS slots, the ladder first (levels in a seeded random order), then the mixed case and the attribution controls.
The calibration slots (`pilot.csv`, never counted) run before the freeze: one slot of each kind at a low rate, to prove the whole path once on this bench."""
from pathlib import Path
import csv,json,hashlib,sys
import b1model
FAMILY=b1model.FAMILY
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('revision',)
FIELDS=('slot','unit','block','version','condition','mode','pod','generations','app','kind','member','rate','repeat','agent_mode')
UNIT_SLOTS=6
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def _row(r,**more):return dict(r,poll_ms='',watch='',**more)
def roster():return [_row(r) for r in _rows('slots.csv')]
def pilots():return [_row(r) for r in _rows('pilot.csv')]
def units():
    seen=[];count={}
    for r in roster():
        if r['unit'] not in count:seen.append(r['unit']);count[r['unit']]=0
        count[r['unit']]+=1
    return [dict(unit=u,kind='block',concurrency=1,size=count[u]) for u in seen]
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def blocks():return 1
def agent_mode(kind):return 'enforce'
def generate(_ignored=None):
    """slots.csv rows in the order run: ladder, mixed case, attribution controls (the order of b1model.rows)."""
    rows=[]
    base=b1model.rows()
    for i in range(0,len(base),UNIT_SLOTS):
        chunk=base[i:i+UNIT_SLOTS];u=i//UNIT_SLOTS+1
        for k,r in enumerate(chunk,1):
            n=i+k
            rows.append(dict(slot='B1-%03d'%n,unit='U%02d'%u,block=1,version=r['version'],condition=r['level'],kind=r['kind'],mode=agent_mode(r['kind']),pod=n,generations=1,
                             app=b1model.APP,member=k,rate=r['rate'],repeat=r['repeat'],agent_mode=agent_mode(r['kind'])))
    return rows
def generate_pilots():
    plan=[('A2','attribution',b1model.ATTRIBUTION_RATE,'revision'),('M','mixed',0,'unfixed'),('L1','ladder',100,'revision'),('L2','ladder',1000,'revision'),('M','mixed',0,'revision')]   # the paths that no earlier run proved on the bench come first (wrapper device with the kernel trace, then the switch of agents)
    return [dict(slot='BP-%02d'%(i+1),unit='BP',block=0,version=v,condition=c,kind=k,mode=agent_mode(k),pod=100+i+1,generations=1,app=b1model.APP,member=i+1,rate=rate,repeat=0,
                 agent_mode=agent_mode(k),formal=0) for i,(c,k,rate,v) in enumerate(plan)]
def check():
    rows=roster()
    key=lambda r:(r['slot'],r['unit'],r['condition'],r['kind'],r['rate'])
    assert [key(r) for r in rows]==[tuple(str(x) for x in key(r)) for r in generate()],'roster is not the generated one'
    assert len(rows)==len(b1model.rows()),'slot count'
    assert all(int(r['generations'])==1 and r['version'] in b1model.ARMS for r in rows),'fields'
    for u,members in by_unit().items():
        assert len({m['version'] for m in members})==1,'one agent per unit'
        assert len(members)<=UNIT_SLOTS,'unit size'
    for r in rows+pilots():
        plan=b1model.slot_plan(r['kind'],r['condition'],int(r['rate']))
        assert plan['rate']==int(r['rate']) and plan['procs']==1,'row and plan differ: '+r['slot']   # the pilot of the slot refuses a row whose rate is not the rate of its plan
    ps=pilots()
    assert all(r['formal']=='0' and int(r['pod'])>=101 for r in ps),'pilot is formal'
    return len(rows)
if __name__=='__main__':
    if '--check' in sys.argv:print('%d planned slots in %d units, no measurements'%(check(),len(units())))
    elif '--pilots' in sys.argv:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS+('formal',))
        for r in generate_pilots():w.writerow([r[k] for k in FIELDS]+[r['formal']])
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in generate():w.writerow([r[k] for k in FIELDS])
