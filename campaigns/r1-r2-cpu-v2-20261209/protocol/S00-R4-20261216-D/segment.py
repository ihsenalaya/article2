"""Restrict a new acquisition to the unused whole-block suffix of the common roster."""
from datetime import datetime, timezone
from policy_s import HERE, get, rows, require, sha, roster, json, Path

BASE='S00-R4-20261216-D'
def name(sequence):
    require(type(sequence) is int and 1<=sequence<=30,'segment sequence')
    return BASE if sequence==1 else BASE+f'-B{sequence:02d}'

def initial():
    return dict(series=BASE,sequence=1,first_block=1,last_block=30,previous_series=None,previous_ledger_sha256=None)

def check_shape(s):
    k=s['sequence']
    require(s['series']==name(k),'series name')
    require(type(s['first_block']) is int and k<=s['first_block']<=s['last_block']==30,'segment limits')
    if k==1:require(s==initial(),'wrong origin')
    else:require(s['previous_series']==name(k-1),'broken chain')

def prefix(root,plan):
    ledger=root/'ledger.jsonl'
    events=rows(ledger)
    require(events and len(events)%12==0,'open block')
    n=len(events)//3
    require(n<=len(plan),'past roster end')
    for i,slot in enumerate(plan[:n]):
        a,b,c=events[3*i:3*i+3]
        require([e['event'] for e in (a,b,c)]==['reserved','sealed','verified'],'open reservation')
        require(all(e['slot']==slot['slot'] for e in (a,b,c)) and a['series']==b['series']==root.name,'foreign slot')
        require(a['version']==slot['version'] and a['condition']==slot['condition'],'substituted arm')
    return plan[n-1]

def successor(root,seen=None):
    """No eligible successor for a failed or incomplete block. No cloud calls."""
    s=get(root/'segment.json')
    check_shape(s)
    require(s['series']==root.name and not (root/'HOLD.json').exists(),'held or foreign segment')
    require(get(root/'qualified.json')['id']==root.name,'unqualified segment')
    require(not any((root/k).exists() for k in ('held','held-facts')),'open hold')
    if s['sequence']>1:
        require(s==successor(root.parent/s['previous_series'],seen),'broken ancestry')
    plan=roster()[(s['first_block']-1)*4:]
    last=prefix(root,plan)
    stop=get(root/'segment-stop.json')
    digest=sha(root/'ledger.jsonl')
    require(stop['series']==root.name and stop['ledger_sha256']==digest,'stop mismatch')
    require(stop['last_verified_slot']==last['slot'] and stop['last_verified_block']==last['block']<30,'bad boundary')
    require(get(root/'restored.json')['runtimeclass_removed'],'previous runtime not restored')
    states=get(root/'status.json')['states']
    require(all(states['runtimeguard-'+k]==['PowerState/deallocated'] for k in ('pilot','control-plane','worker-a','worker-b')),'previous lease open')
    if seen is not None:
        token=get(root/'reservation.json')['reservation_id']
        require(token not in seen,'reused lease')
        seen.add(token)
    return dict(series=name(s['sequence']+1),sequence=s['sequence']+1,first_block=last['block']+1,last_block=30,
                previous_series=root.name,previous_ledger_sha256=digest)

def select(root):
    s=get(root/'segment.json')
    check_shape(s)
    require(s==get(HERE/'segment.json') and s['series']==root.name==HERE.name,'segment substitution')
    require(not (root/'segment-stop.json').exists(),'closed segment')
    if s['sequence']>1:
        current=get(root/'reservation.json')['reservation_id']
        require(s==successor(root.parent/s['previous_series'],{current}),'unverified continuation')
    return roster()[(s['first_block']-1)*4:]

def boundary(root,plan,reason):
    last=prefix(root,plan)
    require(last['block']<30 and not (root/'HOLD.json').exists(),'not an eligible boundary')
    return dict(series=root.name,last_verified_block=last['block'],last_verified_slot=last['slot'],
        ledger_sha256=sha(root/'ledger.jsonl'),reason=reason,utc=datetime.now(timezone.utc).isoformat())

if __name__=='__main__':
    import sys
    spec=successor(Path(sys.argv[1])) if len(sys.argv)>1 else initial()
    print(json.dumps(spec,sort_keys=True,indent=2))
