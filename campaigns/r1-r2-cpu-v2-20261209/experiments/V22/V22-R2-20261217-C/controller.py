"""One writer. A reservation is never silently replaced. No Azure operations at import."""
import os,time,fcntl,contextlib,sys,subprocess as sp
from policy_s import *
import segment
from reservation import check_clock,checked_rate
@contextlib.contextmanager
def lock(path):
    with path.open('a') as fd:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
def digest_tree(d):
    require(not any(p.is_symlink() for p in d.rglob('*')),'symbolic link in archive')
    return hashlib.sha256(json.dumps({str(f.relative_to(d)):sha(f) for f in sorted(d.rglob('*')) if f.is_file()},sort_keys=True).encode()).hexdigest()
def audit(d,out,private=None):
    from raudit import audit as run
    return run(d,out,private)
def gate(root,private):
    check_clock(private)
    require(get(root/'reservation.json')==get(private/'reservation.json'),'public reservation mismatch')
    require(str(checked_rate(get(root/'prices.json')))==get(root/'reservation.json')['rate'],'rate mismatch')
    require(root.name==ID and (private/'approved').read_text().strip()==ID,'wrong session')
    require(root.parent.name=='V22' and root.resolve()==(HERE.parents[1]/'experiments/V22'/ID).resolve(),'wrong tree')
    require(os.environ.get('ID')==ID and Path(os.environ['X']).resolve()==root.resolve(),'environment')
    require(Path(os.environ['R']).resolve()==private.resolve() and private.name==ID,'private custody')
    require(not (root/'segment-stop.json').exists(),'closed segment')
    require(not (root/'HOLD.json').exists() and not (root/'held').exists() and not (root/'held-facts').exists(),'unresolved hold')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=HERE,check=True)
    for k,h in get(HERE/'checks/generated.json').items():require(sha(root/k)==h,k)
    require(__debug__,'assertions disabled')
def write_new(p,obj):
    with p.open('x') as stream:
        json.dump(obj,stream,sort_keys=True,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())

def qualification(root,stage,private):
    """The calibration slots (three Pods, each applying the same number of generations as a formal Pod) must all be evaluable; they are never counted."""
    import roster
    pilots=get(root/'calibration/pilots.json')
    require(len(pilots['slots'])==len(roster.pilots()),'pilot count')
    require(all(p['class']=='evaluable' for p in pilots['slots']),'pilot not evaluable')
    require([p['slot'].split('-r')[0] for p in pilots['slots']]==[p['slot'] for p in roster.pilots()],'pilot roster')
    return dict(pilots=len(pilots['slots']),calibration=digest_tree(root/'calibration'))
def preflight(root,private):
    gate(root,private)
    import roster as plan_roster
    prior=get(root/'qualified.json')
    require((private/'watchdog-lease').read_text().strip()==get(root/'reservation.json')['reservation_id'],'watchdog binding')
    require(prior['id']==ID and prior['epoch']==int((private/'epoch').read_text()) and prior['pilots']==len(plan_roster.pilots()),'stale qualification')
    require(prior['calibration']==digest_tree(root/'calibration'),'qualification changed')
    require(get(root/'enrolled.json')['worker']['kernel']=='6.8.0-1064-azure','kernel drift')
    require(sha(root/'freeze.sha256')==(private/'remote-freeze').read_text().strip(),'unpublished freeze')
    sp.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=root,check=True)
def freeze(root,private):
    gate(root,private)
    segment.select(root)
    require(not (root/'records').exists() and not (root/'ledger.jsonl').exists(),'formal data already present')
    q=qualification(root,root/'analysis',private)
    require(not any((root/k).exists() for k in ('HOLD.json','held','held-facts')),'open incident')
    q.update(id=ID,epoch=int((private/'epoch').read_text()))
    write_new(root/'qualified.json',q)
    files=list(get(HERE/'checks/generated.json'))+['keys.json','runtime.json','enrolled.json','qualified.json','reservation.json','prices.json']
    with (root/'freeze.sha256').open('x') as stream:
        for name in sorted(files):print(sha(root/name)+'  '+name,file=stream)
