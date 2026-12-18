"""Recompute E9 metrics from the registered schedule and public raw archives."""
import argparse, csv, hashlib, json, pathlib, tarfile, tempfile, sys
from pathlib import Path
import evidence, e9_stats, summary, roster, replay_private_clocks

def check(ok,why):
    if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def get(p):return json.loads(p.read_bytes())
def export(d,target):
    raw=d/'raw.tar.gz'
    index=get(d/'manifest.json')
    check(digest(raw.read_bytes())==index['sha256'],str(raw))
    seen={}
    with tarfile.open(raw,'r:gz') as f:
        for member in f:
            path=target/member.name
            check(member.isfile() and path.resolve().is_relative_to(target.resolve()) and not path.exists(),'unsafe archive')
            data=f.extractfile(member).read()
            seen[member.name]=digest(data)
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(data)
    check(seen==index['members'],'archive index')
def recompute(d):
    result=get(d/'result.json')
    with tempfile.TemporaryDirectory() as work:
        folder=Path(work)
        export(d,folder)
        s=get(folder/'slot.json')
        check(get(d/'slot.json')==s and s['attempt']==d.name==result['attempt'],'attempt')
        if result['status']!='ok':
            # An interrupted collection may still have a valid archive.
            result['finished']=False
            if (folder/'pilot.jsonl').exists():
                with (folder/'pilot.jsonl').open('rb') as journal:
                    result['finished']=any(json.loads(line)['kind']=='closed' for line in journal)
            return result
        check(get(d/'release.json')['verified_absent'],'missing cleanup')
        clocks=folder/'clocks'
        boot={}
        for p in sorted(clocks.glob('*-summary.json')):
            label=p.name[:-len('-summary.json')]
            check(get(p)==replay_private_clocks.summarize(get(clocks/(label+'.json'))),'clock replay')
            for n,x in get(clocks/(label+'-anchors.json')).items():
                pair=x['pilot_boot_id'],x['worker_boot_id']
                check(pair==boot.setdefault(n,pair),'boot change')
        nodes=sorted({n[-1] for n in s['names'].values()})
        check({h[-1] for h in boot}==set(nodes),'missing clock')
        for n in nodes:
            check(boot['runtimeguard-worker-'+n][1]==get(folder/(n+'-load.json'))['boot_id'],'worker identity')
        values,active=summary.resources(folder,nodes,s['duration_s'])
        for name in ('uid.csv','events.csv'):
            check((folder/name).read_bytes()==(d/name).read_bytes(),'public table mismatch')
            (folder/name).unlink()
        vals,verified=evidence.assess(folder,active)
        values.update(vals)
        for name in ('uid.csv','events.csv'):
            check((folder/name).read_bytes()==(d/name).read_bytes(),'recomputed table mismatch')
        check(values==result['metrics']==get(folder/'metrics.json'),'metrics mismatch')
    return result
def ordered_attempts(root):
    """Within a serial reservation, acquisition order is the order of cleanup.

    The random suffix in the directory name does not sort retries by time.
    No following deployment can start until cleanup has been confirmed.
    """
    paths=list((root/'sessions').glob('*/*/result.json'))
    def key(path):
        release=get(path.parent/'release.json')
        check(release['verified_absent'],'missing namespace release')
        return (path.parent.parent.name,release['utc'])
    check(len({key(p) for p in paths})==len(paths),'ambiguous attempt order')
    return sorted(paths,key=key)

def analyze(root,dest):
    plan={r['slot']:r for r in roster.roster()}
    with (root/'roster.csv').open() as f:
        check(list(csv.DictReader(f))==[{k:str(v) for k,v in r.items()} for r in plan.values()],'roster mismatch')
    dest.mkdir(parents=True,exist_ok=False)
    with (dest/'attempts.jsonl').open('x',encoding='utf8',newline='\n') as out:
        for path in ordered_attempts(root):
            d=path.parent
            result=recompute(d)
            print(d.name,result['status'],flush=True)
            if result['pilot']:continue
            check(plan[result['slot']].items()<=get(d/'slot.json').items(),'configuration mismatch')
            print(json.dumps(result,sort_keys=True),file=out)
    return e9_stats.analyze(root/'roster.csv',dest/'attempts.jsonl',dest/'analysis',
        ['achieved_ops_s','offered_ops_s','dropped','generated','emitted','agent_cycles','api_calls_per_cycle','applied_updates_s','verified_reports'])
if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('dest',type=Path)
    args.add_argument('--root',type=Path,default=Path(__file__).parent)
    a=args.parse_args()
    state=analyze(a.root,a.dest)
    print(state['evaluable_slots'],'of',state['planned'])
    sys.exit(0 if state['complete'] else 2)
