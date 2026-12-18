"""E5 roster. Five Pods (nginx, postgres, redis, inference, compile), one block. The calibration slot EP-01 of `pilot.csv` uses Pod number 11 (nginx, short load) and is never counted.
The native diagnostic runs (Pods 6 to 10) are not in the roster: they exist only to explain a failed validation."""
from pathlib import Path
import csv,json,hashlib,sys
FAMILY='E5-R2-20261217'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('revision',)
MODES=('poll-100',)        # the agent configuration of the revision: it re-lists the policies every 100 ms, so that updates are applied at the pace of the polling
FIELDS=('slot','block','version','condition','mode','pod','generations')
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def roster():
    return [dict(r,unit='B-%02d'%int(r['block']),member=1,poll_ms='',watch='') for r in _rows('slots.csv')]
def pilots():
    return [dict(r,unit='EP',member=i+1,poll_ms='',watch='') for i,r in enumerate(_rows('pilot.csv'))]
def units():
    return [dict(unit='B-%02d'%b,kind='block',concurrency=1,size=rcfg_units()) for b in range(1,rcfg_blocks()+1)]
def rcfg_units():
    import rcfg;return rcfg.PODS_PER_UNIT
def rcfg_blocks():
    import rcfg;return rcfg.UNITS
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def check():
    import e5model,rcfg
    rows=roster()
    assert len(rows)==rcfg.PODS and [r['slot'] for r in rows]==['E5-%03d'%i for i in range(1,len(rows)+1)],'roster order'
    assert [int(r['pod']) for r in rows]==list(range(1,rcfg.PODS+1)),'every Pod once, in order'
    assert all(int(r['generations'])==rcfg.GENERATIONS and r['version']=='revision' and r['condition']=='poll-100' and r['mode']=='enforce' for r in rows)
    for r in pilots():
        assert r['formal']=='0' and int(r['pod'])>=11,'pilot is formal'
    assert [e5model.slot(int(r['pod']))[0] for r in rows]==list(e5model.e5apps.APPS)
    assert len(pilots())==1
    return len(rows)
def generate():
    """slots.csv and pilot.csv in the order fixed here, for the protocol directory."""
    import rcfg
    return [dict(slot='E5-%03d'%(i+1),block=i//rcfg.PODS_PER_UNIT+1,version='revision',condition='poll-100',mode='enforce',pod=i+1,generations=rcfg.GENERATIONS) for i in range(rcfg.PODS)]
if __name__=='__main__':
    if '--check' in sys.argv:print('%d planned slots in %d blocks, no measurements'%(check(),len(units())))
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in generate():w.writerow([r[k] for k in FIELDS])
