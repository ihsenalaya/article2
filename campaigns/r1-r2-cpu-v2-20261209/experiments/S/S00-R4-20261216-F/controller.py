"""One writer. A reservation is never silently replaced. No Azure operations at import."""
import os,time,fcntl,contextlib,sys,subprocess as sp
from policy_s import *
from prepare import generate
import segment
import nonevaluable
PILOTS=[('baseline','S1'),('baseline','S2'),('revision','S1'),('revision','S2')]
def exported(d,case):
    files='slot.json namespace-ready.json setup.json initial.json agent-before.json before.json trace-begin.json trace-end.json issuer.json D-before.json D-final.json P-active.json T-active.json maps-active.json identity.json status.json pod.json events.json fixture.json agent.log probe.jsonl anchors.jsonl candidates.jsonl receiver.jsonl evidence.jsonl policy.jsonl verdicts.jsonl api.jsonl collection.json complete.json end.json public.hex'.split()
    if case=='S2':files.append('launcher.jsonl')
    ne=nonevaluable.determine(d)
    if ne is not None:files=[f for f in files if f not in nonevaluable.ACTIVATION]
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
def ledger_state(events,plan):
    i=0;seen=set()
    for r in plan:
        if i==len(events):return i//3
        group=events[i:i+3]
        require([e['event'] for e in group]==['reserved','sealed','verified'],'hold / incomplete reservation')
        require(all(e['slot']==r['slot'] for e in group),'slot mismatch')
        for k in ['trial','name','version','condition','reference','series']:require(group[0][k]==group[1][k],'seal mismatch')
        require(group[0]['series']==ID and group[0]['version']==r['version'] and group[0]['condition']==r['condition'] and group[0]['reference']==REFERENCES[r['version']],'mixed plan')
        require(group[0]['trial'] not in seen,'duplicate trial')
        seen.add(group[0]['trial']);i+=3
    require(len(events)==i,'unplanned events')
    return len(plan)
def census(reports,plan):
    require(len(reports)==len(plan)==120,'incomplete')
    return segment_census(reports,plan)
def segment_census(reports,plan):
    n=len(plan)
    require(n>0 and n%4==0 and len(reports)==n,'partial block')
    for k in ('uid','container','decision','policy','trial','slot','report'):
        require(len({x[k] for x in reports if x[k]})==n,'duplicate or missing '+k)
    require(len(set(x['boot'] for x in reports))==1,'worker reboot')
    require(Counter((x['version'],x['condition']) for x in reports)==Counter({(v,c):n//4 for v in REFERENCES.values() for c in ('S1','S2')}),'unbalanced')
    for x,r in zip(reports,plan):
        require((x['slot'],x['condition'],x['version'])==(r['slot'],r['condition'],REFERENCES[r['version']]),'incorrect order')
        require(x['calls']==1000 and x['verified_cleanup'] and x['before']==x['after']==0,'partial record')
        if x['classification']=='non_evaluable':require(x['valid'] is False and x['non_evaluable']['reason']==nonevaluable.REASON,'non-evaluable record')
        else:require(x['valid'] and x['classification'] in ('effect','no_observed_effect'),'unresolved outcome')
    return sum(x['calls'] for x in reports)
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
def qualification(root,verify,stage,private):
    from protect import filter_trace
    for i,(v,c) in enumerate(PILOTS,1):
        d=root/'calibration'/('pilot-%02d'%i)
        filter_trace(d)
        info=audit(d,stage/d.name,verify,dict(version=v,condition=c),private)
        require(info['post_control'] and info['classification']!='inconclusive','pilot witness')
    for i in [2,3,4,8]:
        d=root/'controls'/('sc%02d'%i)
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
    return dict(pilots=4,SC06='not applicable, OCI only',controls=digest_tree(root/'controls'),calibration=digest_tree(root/'calibration'))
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
def preflight(root,private):
    gate(root,private)
    prior=get(root/'qualified.json')
    require((private/'watchdog-lease').read_text().strip()==get(root/'reservation.json')['reservation_id'],'watchdog binding')
    require(prior['id']==ID and prior['epoch']==int((private/'epoch').read_text()) and prior['pilots']==4,'stale qualification')
    require(prior['controls']==digest_tree(root/'controls') and prior['calibration']==digest_tree(root/'calibration'),'qualification changed')
    require(prior['cleanup_challenges']==digest_tree(root/'challenges'),'challenge changed')
    require(get(root/'enrolled.json')['worker']['kernel']=='6.8.0-1064-azure','kernel drift')
    require(sha(root/'freeze.sha256')==(private/'remote-freeze').read_text().strip(),'unpublished freeze')
    sp.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=root,check=True)
def write_new(p,obj):
    with p.open('x') as stream:
        json.dump(obj,stream,sort_keys=True,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
def retain_hold(d,out,verify):
    """Try to recover an independently verifiable endpoint, never promote the slot."""
    report=dict(slot=d.name,eligible=False,attempted=None,observed_pre=None,observed_post=None,
                boundary=None,reason='missing or incomplete archive')
    if not d.exists():return report
    from facts import preserve
    preserve(d,out)
    report['raw_digest']=digest_tree(d)
    if (d/'receiver.jsonl').is_file():
        try:
            stream=rows(d/'receiver.jsonl')
            report['raw_forbidden_witness_rows']=sum(r['port']==32181 and '/' in r['marker'] for r in stream)
        except (ValueError,TypeError,KeyError):
            report['raw_forbidden_witness_rows']=None
    try:
        # Keep the frozen trial verifier and clock bounds. Only the cleanup gate is separate.
        data=verify(d,out)
        report.update(attempted=data['calls'],observed_pre=data['pre_receipts'],
            observed_post=data['post_receipts'],boundary=data['boundary'],
            reason='endpoint replayed, hold remains',residual_rules=data['after'])
    except Exception as exc:
        report['replay_failure']=type(exc).__name__
    return report

def execute(root,private,publish):
    """Call only within the approved guarded session. publish must confirm the remote SHA."""
    preflight(root,private)
    require((root/'ledger.jsonl').exists() or check_clock(private)<=8400,'formal admission cutoff')
    sys.path.insert(0,str(root))
    from run import drive,record,here
    from verify import verify
    from protect import filter_trace
    require(here==root.resolve(),'wrong runner')
    from setup import clean
    plan=segment.select(root)
    expected_boot=get(root/'enrolled.json')['worker']['boot']
    require(expected_boot and all(get(d/'before.json')['boot']==expected_boot for d in (root/'calibration').iterdir() if d.is_dir()),'pilot boot change')
    with lock(private.parent/'runtimeguard-s.lock'):
        ledger=root/'ledger.jsonl'
        events=rows(ledger) if ledger.exists() else []
        count=ledger_state(events,plan)
        require(count%4==0,'incomplete previous block')
        existing={p.name for p in (root/'records').glob('*')}
        require(existing=={r['slot'] for r in plan[:count]},'orphan directory')
        reports=[]
        for i,r in enumerate(plan):
            name=r['slot'];d=root/'records'/name;out=root/'analysis'/name
            if i<count:
                require(sha(out/'result.json')==events[3*i+2]['summary'],'result changed')
                prior=get(out/'result.json')
                require(prior['raw_digest']==digest_tree(d),'archive changed')
                require(prior['boot']==expected_boot,'prior boot change')
                reports.append(prior)
                continue
            if i%4==0:
                preflight(root,private)
                reason=None
                stop=private/'stop-after-block.json'
                if stop.exists():
                    request=get(stop)
                    require(request['reservation_id']==get(private/'reservation.json')['reservation_id'],'unbound stop')
                    reason='operator requested boundary'
                if reason is None:
                    try:
                        # One whole block at a time. Never amend the common 120-slot denominator.
                        check_clock(private,block=True,remaining_slots=4)
                    except ValueError as exc:
                        if str(exc) not in ('insufficient block allowance','insufficient block clock headroom','insufficient publication headroom'):raise
                        reason=str(exc)
                if reason:
                    require(i>0,'no completed block')
                    calls=segment_census(reports,plan[:i])
                    write_new(root/'segment-stop.json',segment.boundary(root,plan,reason))
                    publish(root,'segment-stop')
                    return dict(status='segment closed',calls=calls,blocks=i//4)
                require(clean()['boot']==expected_boot,'worker boot before block')
            else:check_clock(private)
            require(not d.exists() and not out.exists(),'already used')
            require(sum(x['classification']=='non_evaluable' for x in reports)<=nonevaluable.LIMIT,'too many non-evaluable trials, systematic fault')
            try:
                drive(name,r['version'],r['condition'],False)
                filter_trace(d)
                obj=audit(d,out,verify,r,private)
                require(obj['boot']==expected_boot,'boot change')
                require(all(obj['trial']!=a['trial'] and obj['uid']!=a['uid'] for a in reports),'duplicate identity')
                require(obj['authorized_control'] or obj['classification']=='non_evaluable','authorized witness failure')
                require(obj['classification']!='inconclusive','inconclusive, retain and stop')
                record(ledger,event='verified',slot=name,summary=sha(out/'result.json'))
                reports.append(obj)
            except BaseException as e:
                # Durable veto before any diagnostic step, including redaction.
                write_new(root/'HOLD.json',dict(slot=name,error=type(e).__name__))
                record(ledger,event='hold',slot=name)
                if d.exists():
                    from facts import preserve
                    preserve(d,root/'held-facts'/name)
                    filter_trace(d)
                diagnostic=root/'held'/name
                diagnostic.mkdir(parents=True,exist_ok=False)
                observed=retain_hold(d,diagnostic/'endpoint',verify)
                write_new(diagnostic/'observations.json',observed)
                publish(root,name)
                raise
            if (i+1)%4==0 or time.time()-int((private/'latest').read_text())>=1800:
                publish(root,name)
        require(ledger_state(rows(ledger),plan)==len(plan),'ledger')
        return census(reports,plan) if len(plan)==120 else segment_census(reports,plan)
def challenge(d,retry):
    """Require the actual error, including the parent ID, in an isolated Azure challenge."""
    meta=get(d/'initial.json');uid=meta['uid'];name=meta['name']
    lines=(d/'post-clean.log').read_text().splitlines()
    parent,=[int(re.search(r' id=(\d+) ',l)[1]) for l in get(d/'trace-end.json')['trace']
             if 'cgroup_mkdir:' in l and 'level=3 ' in l and uid.replace('-','_') in l]
    plans=[i for i,l in enumerate(lines) if 'startup plan' in l and 'uid='+uid in l and 'ok=true' in l]
    hits=[i for i,l in enumerate(lines) if name in l and 'annotate target pod enforcement readiness' in l and 'object has been modified' in l]
    pairs=[(i,max(j for j in plans if j<i)) for i in hits if any(j<i for j in plans)]
    match=[i for i,j in pairs if f'leaf={parent} ' in lines[j]]
    require(match,'no parent conflict observed')
    from qualification import verify_path
    verify_path(d,retry,parent)
    require(any(i>match[-1] for i in plans)==retry,'retry path not demonstrated')
    if retry:
        # A later plan alone cannot prove a successful ready update.
        p=get(d/'retry-P.json');pod=get(d/'retry-pod.json')
        require(p['spec']['binding']['podUID']==pod['metadata']['uid']==uid,'retry identity')
        require(p['status']['appliedPolicyGeneration']==p['metadata']['generation'],'retry generation')
        require(any(c['type']=='EnforcementReady' and c['status']=='True' and c['observedGeneration']==p['metadata']['generation'] for c in p['status']['conditions']),'retry not ready')
        require(int(pod['metadata']['resourceVersion'])>int(get(d/'conflict-pod.json')['metadata']['resourceVersion']),'retry chronology')
        require(any('enforcement-ready' in k and v!=get(d/'conflict-pod.json')['metadata']['annotations'].get(k) for k,v in pod['metadata']['annotations'].items()),'no refreshed annotation')
    require(get(d/'retired.json')['uid']==uid and get(d/'retired.json')['pod_tree_absent'],'missing retirement')
    a=get(d/'agent-before.json')
    require(a['image']==AGENTS['baseline'] and a==get(d/'agent-after.json') and not a['restarts'],'challenge agent')
    seq=[get(d/(k+'.json')) for k in ('before','after','after-stable')]
    for snap in seq:clean_snapshot(snap)
    for x,y in zip(seq,seq[1:]):continuity(x,y)
    return uid

def freeze(root,private):
    gate(root,private)
    segment.select(root)
    require(not (root/'records').exists() and not (root/'ledger.jsonl').exists(),'formal data already present')
    sys.path.insert(0,str(root))
    from verify import verify
    q=qualification(root,verify,root/'analysis',private)
    uids={challenge(root/'challenges'/key,flag) for key,flag in [('disappearance',False),('retry',True)]}
    require(len(uids)==2,'challenge reuse')
    require(not any((root/k).exists() for k in ('HOLD.json','held','held-facts')),'open incident')
    q.update(id=ID,epoch=int((private/'epoch').read_text()),cleanup_challenges=digest_tree(root/'challenges'))
    write_new(root/'qualified.json',q)
    files=list(get(HERE/'checks/generated.json'))+['keys.json','runtime.json','enrolled.json','qualified.json','reservation.json','prices.json']
    with (root/'freeze.sha256').open('x') as stream:
        for name in sorted(files):print(sha(root/name)+'  '+name,file=stream)
