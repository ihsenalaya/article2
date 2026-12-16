"""Public final reconciliation. Requires a clean published export and all 120 real starts."""
from controller import *
from analysis_s import render
import tempfile
def release(root):
    power=get(root/'power.json')
    roles={'runtimeguard-worker-a','runtimeguard-pilot','runtimeguard-control-plane'}
    require(len(power)==3 and {p['vm'] for p in power}==roles,'power scope')
    require(all(p['state']==['PowerState/deallocated'] for p in power),'shutdown pending')
    states=get(root/'status.json')['states']
    require(all(states[k]==['PowerState/deallocated'] for k in roles|{'runtimeguard-worker-b'}),'instance view')
    restored=get(root/'restored.json')
    require(restored['config']['config']==restored['config']['initial'] and restored['runtimeclass_removed'],'containerd restoration')
    chk=get(root/'restore-check.json')
    require(chk['runtime']=='active' and not chk['runtimeclass'],'runtime restoration')
    clean_snapshot(chk['clean'])
def reconcile(root,out):
    require(__debug__ and root.name==ID and not (root/'HOLD.json').exists(),'wrong release or open hold')
    plan=roster()
    events=rows(root/'ledger.jsonl')
    require(ledger_state(events,plan)==120,'expected 120')
    require({d.name for d in (root/'records').iterdir()}=={r['slot'] for r in plan},'unexpected records')
    release(root)
    from reservation import check_history
    t=get(root/'reservation.json')
    require(str(checked_rate(get(root/'prices.json')))==t['rate'],'price proof')
    check_history(t,events,get(root/'power.json'),get(root/'status.json'))
    sp.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=root,check=True)
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=HERE,check=True)
    for k,h in get(HERE/'checks/generated.json').items():require(sha(root/k)==h,k)
    sys.path.insert(0,str(root))
    from verify import verify,here
    require(here==root.resolve(),'wrong verifier')
    q=get(root/'qualified.json')
    require(q['id']==ID and q['cleanup_challenges']==digest_tree(root/'challenges'),'challenge digest')
    for key,flag in [('disappearance',False),('retry',True)]:challenge(root/'challenges'/key,flag)
    rerun=qualification(root,verify,out,None)
    require(all(q[k]==v for k,v in rerun.items()),'stale qualification')
    reports=[]
    for i,r in enumerate(plan):
        s=r['slot'];d=root/'records'/s
        require(sha(d/'original.sha256')==events[3*i+1]['digest'],'original custody')
        obj=audit(d,out/s,verify,r)
        require(sha(out/s/'result.json')==events[3*i+2]['summary'] and obj['trial']==events[3*i]['trial'],'journal mismatch')
        require(digest_tree(out/s)==digest_tree(root/'analysis'/s),'reproduction mismatch')
        stamps={x['stage']:int(x['worker_ns']) for x in csv.DictReader((out/s/'timeline.csv').open())}
        reports.append(dict(obj,creation_to_exec_ns=stamps['exec']-stamps['created']))
    require(census(reports,plan)==120000,'call census')
    render(reports,out/'tables','RuntimeGuard S    /    120 starts across four conditions')
    from independent import reconcile as independent_reconcile
    require(independent_reconcile(root,out/"tables")==120000,"independent census")
    return reports
if __name__=='__main__':
    root=HERE.parents[1]/'experiments/S'/ID
    out=Path(sys.argv[1]).resolve()
    require(not out.exists() and root not in out.parents,'new output outside the raw data required')
    result=reconcile(root,out)
    print(len(result),'records reconciled. Check the publication SHA, figure and external review separately.')
