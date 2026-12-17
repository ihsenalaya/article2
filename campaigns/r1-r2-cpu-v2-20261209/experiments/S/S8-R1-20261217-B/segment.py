"""Restrict a new acquisition to the unused whole-unit suffix of the S8 roster."""
from datetime import datetime, timezone
from policy_s import HERE, get, rows, require, sha, json, Path
import roster as plan_lib

BASE='S8-R1-20261217-B'
FIRST_UNIT=18   # B continues the held series S8-R1-20261217-A at its first unfinished unit (D-18)
UNITS=30
def name(sequence):
    require(type(sequence) is int and 1<=sequence<=UNITS,'segment sequence')
    return BASE if sequence==1 else BASE+f'-B{sequence:02d}'

def initial():
    return dict(series=BASE,sequence=1,first_unit=FIRST_UNIT,last_unit=UNITS,previous_series=None,previous_ledger_sha256=None,continues='S8-R1-20261217-A')

def check_shape(s):
    k=s['sequence']
    require(s['series']==name(k),'series name')
    require(type(s['first_unit']) is int and k<=s['first_unit']<=s['last_unit']==UNITS,'segment limits')
    if k==1:require(s==initial(),'wrong origin')
    else:require(s['previous_series']==name(k-1),'broken chain')

def plan(first_unit=1):
    by=plan_lib.by_unit()
    return [(u,by[u['unit']]) for u in plan_lib.units()][first_unit-1:]

def prefix(root,units):
    """Whole units finished in this series, in roster order. The last one is returned with its index."""
    from s8exec import resume
    finished,_=resume(root,units)
    require(finished and finished==[u['unit'] for u,_ in units[:len(finished)]],'no finished unit')
    return units[len(finished)-1][0],len(finished)

def successor(root,seen=None):
    """No eligible successor for a held series. No cloud calls."""
    s=get(root/'segment.json')
    check_shape(s)
    require(s['series']==root.name and not (root/'HOLD.json').exists(),'held or foreign segment')
    require(get(root/'qualified.json')['id']==root.name,'unqualified segment')
    require(not any((root/k).exists() for k in ('held','held-facts')),'open hold')
    if s['sequence']>1:
        require(s==successor(root.parent/s['previous_series'],seen),'broken ancestry')
    units=plan(s['first_unit'])
    last,n=prefix(root,units)
    stop=get(root/'segment-stop.json')
    digest=sha(root/'ledger.jsonl')
    require(stop['series']==root.name and stop['ledger_sha256']==digest,'stop mismatch')
    require(stop['last_finished_unit']==last['unit'] and stop['finished_units']==n,'bad boundary')
    require(n+s['first_unit']-1<UNITS,'no unit left')
    require(get(root/'restored.json')['runtimeclass_removed'],'previous runtime not restored')
    states=get(root/'status.json')['states']
    require(all(states['runtimeguard-'+k]==['PowerState/deallocated'] for k in ('pilot','control-plane','worker-a','worker-b')),'previous lease open')
    if seen is not None:
        token=get(root/'reservation.json')['reservation_id']
        require(token not in seen,'reused lease')
        seen.add(token)
    return dict(series=name(s['sequence']+1),sequence=s['sequence']+1,first_unit=s['first_unit']+n,last_unit=UNITS,
                previous_series=root.name,previous_ledger_sha256=digest)

def select(root):
    s=get(root/'segment.json')
    check_shape(s)
    require(s==get(HERE/'segment.json') and s['series']==root.name==HERE.name,'segment substitution')
    require(not (root/'segment-stop.json').exists(),'closed segment')
    if s['sequence']>1:
        current=get(root/'reservation.json')['reservation_id']
        require(s==successor(root.parent/s['previous_series'],{current}),'unverified continuation')
    return plan(s['first_unit'])

def boundary(root,units,reason):
    last,n=prefix(root,units)
    require(not (root/'HOLD.json').exists(),'not an eligible boundary')
    return dict(series=root.name,last_finished_unit=last['unit'],finished_units=n,
        ledger_sha256=sha(root/'ledger.jsonl'),reason=reason,utc=datetime.now(timezone.utc).isoformat())

if __name__=='__main__':
    import sys
    spec=successor(Path(sys.argv[1])) if len(sys.argv)>1 else initial()
    print(json.dumps(spec,sort_keys=True,indent=2))
