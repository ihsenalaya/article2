"""Audit the separate D1 denominators. No infrastructure access."""
from pathlib import Path
import csv
import hashlib
import json
import collect
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'summary'))
import report
from device_summary import summarize
from revocation import replay_public

ROOT=Path(__file__).resolve().parent
DATA=ROOT.parents[2]/"experiments"/"HCPU"/ROOT.parent.name

def require(test, error):
    if not test:
        raise ValueError(error)

def read(p):
    require(p.is_file() and not p.is_symlink(),"missing or linked data")
    return json.loads(p.read_bytes())

def prefixes(root, label):
    paths=sorted(p for p in root.glob(label+"-*") if p.name!="valid-replay.json")
    require(len(paths)<=10 and all(p.name==label+"-%02d"%i and p.is_dir() and not p.is_symlink()
            for i,p in enumerate(paths,1)),label+" history is discontinuous")
    return paths

def functional(data, slots):
    q=data/'q8'
    positive=prefixes(q,'valid')
    plan=read(q/'freeze.json')['cycles']
    seen=set()
    states={}
    def add(key):
        require(key in slots and key not in seen,'unexpected or repeated start')
        seen.add(key)
    require(len(plan)==10 and [r["uid_slot"] for r in plan]==["D1-Q8-valid-%02d"%i for i in range(1,11)],'Q8 plan')
    if positive:
        pos,_=report.aggregate(positive)
        require(len(positive)==pos["phases"]["valid"]["observed"],'Q8 prefixes')
        for i,p in enumerate(positive,1):
            row=plan[i-1]
            require(row["parent"]=="D1-F-valid-%02d"%i and row["previous_epoch"]=="D1-Q7-valid-%02d"%i,
                    'wrong parent or issuer')
            require(len(read(p/'manifest.json')['private_commitments'])==i,'wrong prefix size')
            add(row["parent"])
        if (q/'linkage.json').exists():
            checks=read(q/'linkage.json')
            require(checks['distinct_pods']==len(positive)==len(checks['cycles']) and
                    [a['slot'] for a in checks['cycles']]==[a['uid_slot'] for a in plan[:len(positive)]],
                    'physical session mapping')
            for k in ('uid_sha256','leaf','session_sha256','container_sha256','decision_hash','chain_sha256'):
                require(len(set(x[k] for x in checks['cycles']))==len(positive),'duplicate '+k)
            require(all(x['empty_reads']==2 and x['revoked'] is True and x['reports']==x['verified_live']+x['verified_at_retirement']
                 for x in checks['cycles']),'retirement')
    pairs=summarize.reconcile(q)
    for i,r in enumerate(pairs[1:],1):
        require(r["model_executed"] is False and r['phase']=='functional_device_open','device scope')
        for arm in ('allow','deny'):
            add("D1-F-gpu_%s-%02d"%(arm,i))
    history=[]
    for i,p in enumerate(prefixes(q,'nv1'),1):
        stats=replay_public.replay(p)
        records=(p/'trials.jsonl').read_bytes().splitlines()
        require(records[:-1]==history and len(records)==i==stats['closed'],'withdrawal prefix drift')
        add('D1-F-revoke-%02d'%i)
        history=records
    retrospective={}
    comp=q/'contrasts'
    if comp.exists():
        a=read(comp/'summary.json')
        require(a['independent_physical_negative_trials']==a['new_hardware_runs']==a['keys_released']==0 and
                a['distinct_positive_pods']==len(positive),'contrast scope')
        with (comp/'conditions.csv').open(newline='',encoding='utf-8') as f:
            for r in csv.DictReader(f):
                require(r['case'] not in retrospective and int(r['comparisons'])==len(positive)==
                      sum(int(r[k]) for k in ('rejected','unexpected','unsupported')),'contrast accounting')
                retrospective[r['case']]={k:int(r[k]) for k in ('comparisons','rejected','unexpected','unsupported')}
        require(set(retrospective)=={r['case'] for r in slots.values() if r['family'] in ('quality','binding')},'contrast roster')
    for s,r in slots.items():
        name=r['case']
        row=states.setdefault(name,dict(family=r['family'],case=name,planned=0,documented=0,
            evidence={'session':'positive encrypted batches','device':'targeted open only, no paired inference',
                      'revocation':'one fourth request, no sustained endpoint'}.get(r['family'],'no live observation'),
            retrospective=retrospective.get(name)))
        row['planned']+=1
        row['documented']+=int(s in seen)
    for row in states.values():
        row['missing']=row['planned']-row['documented']
    require(len(states)==24 and sum(s['planned'] for s in states.values())==240,'incomplete plan')
    return list(states.values())

def run(data=DATA):
    source=ROOT/'frozen.json'
    require(hashlib.sha256(source.read_bytes()).hexdigest()==report.PIN,'frozen design')
    intended=[x for x in read(source)['slots'] if 'case' in x]
    by_slot={x['slot']:x for x in intended}
    require(len(by_slot)==len(intended)==240,'repeated design slot')
    scopes=functional(data,by_slot)
    measured=sum(s['documented'] for s in scopes)
    q7=data/'q7'
    main,_=report.aggregate([q7/'pilot',*sorted(q7.glob('main-prefix-*')),q7/'main'])
    cost={k:main['phases'][k] for k in ('pilot','main')}
    tpm=collect.replay(data/'vtpm-cost')
    require(tpm['count']<=1000,'signature surplus')
    return dict(design_sha256=report.PIN,scope="Public D1 receipts. Technical subtests and full experimental conclusions have different coverage.",
                functional_inventory=dict(planned=240,documented=measured,missing=240-measured,conditions=scopes),
                cost=cost,signatures=tpm['count'],hardware_qualification=False,complete=False,
                limitations=["Only the most recent cumulative prefix is counted.",
                             "Receipt counts include targeted device-open subtests and a point observation after withdrawal.",
                             "Qualification, superseded cohorts and historical comparisons add zero functional trials.",
                             "Raw credential, attestation, KBS and physical assignment verification requires the private archive."])

if __name__=="__main__":
    print(json.dumps(run(),sort_keys=True,indent=2))
