"""One writer. A reservation is never silently replaced. No Azure operations at import."""
import os,time,fcntl,contextlib,sys,subprocess as sp
from policy_s import *
import segment
import nonevaluable
def exported(d,case):
    files='slot.json namespace-ready.json setup.json initial.json agent-before.json before.json trace-begin.json trace-end.json issuer.json D-before.json D-final.json P-active.json T-active.json maps-active.json identity.json status.json pod.json events.json fixture.json agent.log probe.jsonl anchors.jsonl candidates.jsonl receiver.jsonl evidence.jsonl policy.jsonl verdicts.jsonl api.jsonl collection.json complete.json end.json public.hex'.split()
    if case=='S2':files.append('launcher.jsonl')
    ne=nonevaluable.determine(d)
    if ne is not None:files=[f for f in files if f not in nonevaluable.ACTIVATION]
    if not (d/'T-active.json').exists():files=[f for f in files if f not in ('T-active.json','verdicts.jsonl')]
    for f in files:
        p=d/f
        require(p.is_file() and p.stat().st_size>0 and not p.is_symlink(),'hold before deletion: '+f)
        if f.endswith('.json'):get(p)
        if f.endswith('.jsonl'):rows(p)
    ns=get(d/'namespace-ready.json')
    require(ns['namespace']==get(d/'fixture.json')['metadata']['namespace'] and ns['launcher']==(case=='S2'),'namespace scope')
    require(ns['objects']['serviceaccount']['name']=='default' and ns['objects']['serviceaccount']['uid'],'namespace account')
    if case=='S2':require(ns['objects']['configmap']['name']=='kube-root-ca.crt' and ns['objects']['configmap']['uid'],'projected CA')
    require(len(rows(d/'probe.jsonl'))==1000 and get(d/'complete.json')['ok'],'incomplete export')
    require(get(d/'issuer.json')['verified'] and (ne is not None or get(d/'collection.json')['selected']),'chain')
    for phase in ['before','after']:
        for port in ['32181','32182']:require(get(d/(phase+'-'+port+'.json'))['marker'],'witness')
from reservation import check_clock,checked_rate
@contextlib.contextmanager
def lock(path):
    with path.open('a') as fd:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
def digest_tree(d):
    require(not any(p.is_symlink() for p in d.rglob('*')),'symbolic link in archive')
    return hashlib.sha256(json.dumps({str(f.relative_to(d)):sha(f) for f in sorted(d.rglob('*')) if f.is_file()},sort_keys=True).encode()).hexdigest()
def audit(d,out,verify,expected,private=None):
    from facts import preserve
    preserve(d,out)
    exported(d,expected['condition'])
    row=get(d/'slot.json')
    require(row['series']==ID and row['slot']==d.name and row['version']==expected['version'] and row['condition']==expected['condition'],'wrong acquisition')
    require(not get(out/'linkage.json')['errors'] and get(out/'linkage.json')['complete_join'],'join incomplete')
    require(row['reference']==REFERENCES[row['version']] and get(d/'agent-before.json')['image']==AGENTS[row['version']],'wrong image')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    ne=nonevaluable.determine(d)
    obj=nonevaluable.verify(d,out) if ne is not None else verify(d,out)
    stats,calls=nonevaluable.evidence(d,out,obj) if ne is not None else check_call_evidence(d,out,obj)
    after=get(d/'after-stable.json');clean_snapshot(after)
    continuity(get(d/'after.json'),after)
    retired=get(d/'retired.json')
    require(retired['pod_tree_absent'] and retired['uid']==obj['uid'] and retired['agent']==get(d/'agent-before.json'),'retirement')
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    report=dict(**obj,**{k:v for k,v in stats.items() if k!='first_denial_ns'},verified_cleanup=True,raw_digest=digest_tree(d))
    with (out/'attribution.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=['marker','attribution_phase']+[k+'_'+side for k in ('user_ns','kernel_ns','hook_ns','kernel_exit_ns','user_return_ns') for side in ['lo','hi']],extrasaction='ignore',lineterminator='\n')
        writer.writeheader();writer.writerows(calls)
    (out/'result.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    require(not stats['unresolved_calls'],'incomplete or ambiguous call')
    require(not stats['missing_post'],'unresolved verdict after or at activation')
    return report
def gate(root,private):
    check_clock(private)
    require(get(root/'reservation.json')==get(private/'reservation.json'),'public reservation mismatch')
    require(str(checked_rate(get(root/'prices.json')))==get(root/'reservation.json')['rate'],'rate mismatch')
    require(root.name==ID and (private/'approved').read_text().strip()==ID,'wrong session')
    require(root.parent.name=='S' and root.resolve()==(HERE.parents[1]/'experiments/S'/ID).resolve(),'wrong tree')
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

def qualification(root,verify,stage,private):
    """Controls only. The three pilots are checked by the measurement script that ran them."""
    for i in [2,3,4,8]:
        d=root/'controls'/('sc%02d'%i)
        from protect import filter_trace
        filter_trace(d)
        test=get(d/'check.json')
        require((test['exec_count'],test['receipts'])==((1,1000) if i==3 else (0,0)),'control')
        require(get(d/'agent-before.json')==get(d/'agent-after.json') and not get(d/'agent-after.json')['restarts'],'control agent')
        for k in ('before','after','after-stable'):clean_snapshot(get(d/(k+'.json')))
        require(get(d/'retired.json')['pod_tree_absent'],'missing control retirement')
    d=root/'controls/sc02';trusted=get(d/'trusted.json')
    require(trusted['errno']==1 and int(get(d/'provisional.json')['data']['configs'][str(trusted['leaf'])]['value'][6],0)==1,'SC01')
    require(any('tid='+str(trusted['tid'])+' ' in l and 'decision=1 mode=1' in l for l in (d/'agent.log').read_text().splitlines()),'SC01 verdict')
    require('hook' in str(get(d/'status.json')).lower(),'SC05')
    wrong=get(root/'controls/sc08/challenge.json')
    require(wrong['authorized_uid']!=wrong['observed_uid'] and wrong['verified'],'SC08')
    pilots=get(root/'calibration/pilots.json')
    require(pilots['delay']['class']=='evaluable' and pilots['series10']['verdict']=='usable' and pilots['series50']['verdict']=='usable','pilot')
    return dict(pilots=3,SC06='not applicable, OCI only',controls=digest_tree(root/'controls'),calibration=digest_tree(root/'calibration'))
def preflight(root,private):
    gate(root,private)
    prior=get(root/'qualified.json')
    require((private/'watchdog-lease').read_text().strip()==get(root/'reservation.json')['reservation_id'],'watchdog binding')
    require(prior['id']==ID and prior['epoch']==int((private/'epoch').read_text()) and prior['pilots']==3,'stale qualification')
    require(prior['controls']==digest_tree(root/'controls') and prior['calibration']==digest_tree(root/'calibration'),'qualification changed')
    require(get(root/'enrolled.json')['worker']['kernel']=='6.8.0-1064-azure','kernel drift')
    require(sha(root/'freeze.sha256')==(private/'remote-freeze').read_text().strip(),'unpublished freeze')
    sp.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=root,check=True)
def freeze(root,private):
    gate(root,private)
    segment.select(root)
    require(not (root/'records').exists() and not (root/'ledger.jsonl').exists(),'formal data already present')
    sys.path.insert(0,str(root))
    from verify import verify
    q=qualification(root,verify,root/'analysis',private)
    require(not any((root/k).exists() for k in ('HOLD.json','held','held-facts')),'open incident')
    q.update(id=ID,epoch=int((private/'epoch').read_text()))
    write_new(root/'qualified.json',q)
    files=list(get(HERE/'checks/generated.json'))+['keys.json','runtime.json','enrolled.json','qualified.json','reservation.json','prices.json']
    with (root/'freeze.sha256').open('x') as stream:
        for name in sorted(files):print(sha(root/name)+'  '+name,file=stream)
