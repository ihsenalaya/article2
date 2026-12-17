"""REXT roster. Ten blocks of three Pods, one Pod of each case per block, in the frozen order of `slots.csv`.

The order of the cases inside a block is a seeded shuffle (the seed is in the protocol). A slot is one fresh Pod and one revocation. The calibration
slots EP-01..EP-03 of `pilot.csv` (one per case) come first and are never counted."""
from pathlib import Path
import csv,hashlib,random,sys
FAMILY='REXT-R1-20261217'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('revision',)
CASES=('case3','case4','case5')
FIELDS=('slot','block','version','condition','mode','first_policy','count')
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def roster():
    return [dict(r,unit='B-%02d'%int(r['block']),member=i%3+1,poll_ms='',watch='') for i,r in enumerate(_rows('slots.csv'))]
def pilots():
    return [dict(r,unit='EP',member=i+1,poll_ms='',watch='') for i,r in enumerate(_rows('pilot.csv'))]
def units():
    return [dict(unit='B-%02d'%b,kind='block',concurrency=1,size=3) for b in range(1,11)]
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def order(block):
    rng=random.Random(int.from_bytes(hashlib.sha256((FAMILY+'/order/%d'%block).encode()).digest()[:8],'big'))
    cases=list(CASES);rng.shuffle(cases)
    return cases
def check():
    import rcfg
    rows=roster()
    assert len(rows)==rcfg.SLOTS and [r['slot'] for r in rows]==['XT-%03d'%i for i in range(1,len(rows)+1)],'roster order'
    for b in range(1,rcfg.UNITS+1):
        block=rows[3*(b-1):3*b]
        assert [int(r['block']) for r in block]==[b]*3 and [r['condition'] for r in block]==order(b),'block order'
    assert sorted(r['condition'] for r in rows)==sorted(list(CASES)*rcfg.TRIALS_PER_CASE),'ten of each case'
    for r in rows:assert r['version']=='revision' and r['mode']=='enforce','row '+r['slot']
    pl=pilots()
    assert len(pl)==3 and [r['condition'] for r in pl]==list(CASES) and all(r['formal']=='0' for r in pl),'pilots'
    return len(rows)
def generate():
    """slots.csv in the order fixed here, for the protocol directory."""
    import rcfg
    out=[]
    for b in range(1,rcfg.UNITS+1):
        for j,c in enumerate(order(b)):
            out.append(dict(slot='XT-%03d'%(len(out)+1),block=b,version='revision',condition=c,mode='enforce',first_policy=1,count=1))
    return out
if __name__=='__main__':
    if '--check' in sys.argv:print('%d planned slots in %d blocks, no measurements'%(check(),len(units())))
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in generate():w.writerow([r[k] for k in FIELDS])
