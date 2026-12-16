"""Re-run the new checks on historical files, never emit new formal data."""
import tempfile,sys,importlib.util
from controller import *
def replay(tmp):
    test=tmp/ID
    hashes=generate(test)
    require(hashes==get(HERE/'checks/generated.json'),'generated source drift')
    sys.path.insert(0,str(Q2))
    sys.path.extend([str(HERE.parents[1]/'scripts'),str(HERE.parents[1]/'qcpu/timing')])
    spec=importlib.util.spec_from_file_location('offline_replay',test/'verify.py')
    v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
    # Pin only to the actual historical keys, policy and digests for a historical replay.
    v.here=Q2
    totals=Counter();classes=Counter();problems=[]
    for d in sorted((Q2/'records').iterdir()):
        out=tmp/d.name
        exported(d,get(d/'slot.json')['condition'])
        result=v.verify(d,out)
        for file in ('summary.json','calls.csv','timeline.csv','clock.json'):
            require(sha(out/file)==sha(Q2/'analysis'/d.name/file),'historical change '+d.name+' '+file)
        totals['starts']+=1
        totals['attempts']+=result['calls']
        totals['forbidden_pre']+=result['pre_receipts']
        totals['forbidden_post']+=result['post_receipts']
        try:stats,calls=check_call_evidence(d,out,result)
        except ValueError as exc:
            problems.append([d.name,str(exc)])
            require(d.name=='S-063' and str(exc)=='residual rules','unexpected hold')
            continue
        totals['clean']+=1
        totals['verifier_valid']+=int(stats['valid'])
        totals['verifier_positive']+=int(stats['valid'] and stats['authorized_and_compliant'])
        classes.update(stats['phases'])
    require(problems==[['S-063','residual rules']] and totals['clean']==62,'incorrect gate')
    return dict(source=Q2.name,historical_only=True,totals=totals,phase_counts_clean=classes,holds=problems)
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:print(json.dumps(replay(Path(tmp)),indent=2))
