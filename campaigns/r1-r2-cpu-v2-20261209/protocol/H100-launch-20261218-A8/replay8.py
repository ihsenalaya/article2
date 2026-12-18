"""Descriptive public replay. Never delegate a key release to a replay."""
from pathlib import Path
import tempfile
import sys
import json
from datetime import datetime
HERE=Path(__file__).resolve().parent
RESULT=HERE.parents[1]/"experiments"/"HCPU"/HERE.name
sys.path.insert(0,str(HERE))
import retirement
import assemble8
import guard6 as g
from replay import inventory

def check_release(q):
    at=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
    off=q['off']
    g.need(q['independent']['status']==off['state']=='PowerState/deallocated' and
           at(q['created'])<at(off['at'])<=at(q['independent']['at'])<=at(q['cap']),"release")
    g.need((at(q['cap'])-at(q['created'])).total_seconds()==2700 and
           (at(q['cap'])-at(q['guard'])).total_seconds()>=900 and
           abs((at(off['at'])-at(q['created'])).total_seconds()-off['seconds'])<=1 and
           abs(off['computeUSD']-6.98*off['seconds']/3600)<1e-4 and off['computeUSD']<=5.24,"budget")

def check_reports(rows):
    reports=[]
    for row in rows:
        signed=row["signatures"]
        if signed is not None:
            g.need(signed==dict(hardware_verified=False,may_release=False,signatures_consistent=True),"bundle scope")
        for i,r in enumerate(row['reports'],1):
            g.need(r["sequence"]==i and g.SHA.fullmatch(r["sha256"]) and r["valid"] is True and
                   r["compliant"]==(r["conformance"]=="conform" and r["authorization"]=="authorized"),"T summary")
            reports.append(r)
        if row['controller_verified']:
            cut=row['boundary']
            g.need(row['command_status']==0 and row['engine'] in ('transformers','vllm') and cut and
                   cut['result_sha256']==row['commitments']['result'] and
                   'result-boundary.json' in row['commitments'] and 'end-to-end' in row['commitments'],
                   'missing cut or result')
            ids=row['binding']
            g.need(ids and cut['binding']==ids['binding'] and cut['decision']==ids['decision_digest']
                   and cut['policy']==ids['policy_digest'] and cut['generation']==row['generation'],'binding drift')
            retirement.validate(row['reports'],cut)
            g.need(all(r['verified_live'] for r in row['reports'][:cut['sequence']]),'unverified prefix')
            steps=[e['event'] for e in row['timeline']]
            g.need(steps.count('result-fenced')==1 and
                   steps.index('sentinel')<steps.index('result-fenced')<steps.index('archived'),'ordering')
        if row["binding"] is not None:
            b=row["binding"]
            g.need(b["assignment"]==row["commitments"]["mapping"] and b["observed_consistency"] and
                b["proof_count"]==1+row["independent_reattestations"] and
                b["hardware_verified"] is False and b["may_release"] is False,"private cross-check scope")
        g.need(row['cleanup'] and {'removed-00.json','removed-01.json'}<=set(row["commitments"]),"cleanup")
    g.need(len({r['sha256'] for r in reports})==len(reports),"duplicate T")
    return reports

def replay(q,root):
    check_release(q)
    build=assemble8.build(root)
    g.need(all(q['frozen'][n]==sha for n,sha in build.items()),"frozen code")
    g.need(q['schema']=="H0-A8/1" and q['profile']==g.PROFILE,"profile")
    g.need(all(q['cache'][f] is True for f in ('secure_boot','cc','v2','model_checked')) and
           q['cache']['image']['verified'] and g.IMAGE.endswith(q['cache']['image']['manifest']),"cache")
    rows=q["rows"]
    for k in ('id','workload_uid_sha256','leaf','container_sha256'):
        g.need(len({r[k] for r in rows})==len(rows),"duplicate "+k)
    g.need(len({r['gpu_sha256'] for r in rows})==1,"device drift")
    reports=check_reports(rows)
    names=[r["engine"] for r in rows]
    order=['grant','withhold','transformers','vllm']
    g.need(names==order[:len(names)],'unexpected ordering')
    for r,e in zip(rows[:2],[0,1]):
        g.need(r['result']==dict(mode=1,decision=e,errno=e,matched=True,valid=True,authorized_and_compliant=e==0),
               'device result')
        g.need(r['command_status']==0 and r['binding'] and r['signatures'] and
               any(t['verified_live'] and t['conformance']==('violation' if e else 'conform') and
                   t['compliant']==(e==0) for t in r['reports']),'signed device outcome')
        if e==0:
            g.need(not r['denied'],'unexpected denial')
        else:
            g.need(any(v['path']=='/dev/nvidia0' and v['kind']==4 and v['pid']==r['pid']
                       for v in r['denied']),'missing attributed negative control')
    sys.path.insert(0,str(root/'verified'/'H100-R3-20261217'))
    import h0
    prompts={'transformers':0,'vllm':0}
    for r in rows[2:]:
        g.need(r['controller_sha256']==build["admit6.py"] and r['profile_sha256']==build["h0profile.py"],"controller")
        if r['result'] is not None:
            g.validate_result(r['engine'],r['result'],h0)
            prompts[r['engine']]=len(r['result']['labels'])
        if r['command_status']==0:
            g.need(r['result'] is not None and r['controller_verified'] and r['reports'] and not r['denied'] and
                   r['signatures'] and r['lifecycle']==[dict(state='created',pid=r['pid'],at=r['lifecycle'][0]['at'])],
                   "protected model")
            if r['engine']=='vllm':
                g.need(r['markers']==dict(backend=True,version=True,skipped=True,cc_copy=True),"backend")
    if q['exit']!=0:
        g.need(q['restored'] and q['restored']<q['off']['at'] and q['stages'].get('closed')==0 and
               any(v!=0 for v in q['stages'].values()) and q['comparison'] is None,'unresolved hold')
        g.need(names==order and q['stages']=={stage:int(stage=='vllm') for stage in (
            'opened','identify','cache','grant','withhold','switch','transformers','vllm','restore','closed')}
            and prompts==dict(transformers=4,vllm=0),'recorded failure')
        observed=[(len(x['reports']),sum(t['verified_live'] for t in x['reports'])) for x in rows]
        g.need(observed==[(6,6),(7,7),(27,24),(49,43)],'archive counts')
        model=rows[-1]
        g.need(model['binding'] and model['signatures'] and model['markers']==
               dict(backend=True,version=True,skipped=True,cc_copy=True) and
               model['boundary'] is None and model['command_status']==1,'vLLM stop')
        g.need(all(r['dropped']==0 and r['loss_unknown'] is False for r in reports),'reported loss')
        for r in model['reports']:
            n=r['sequence']
            g.need(r['conformance']==('conform' if n<43 else 'violation') and
                   r['authorization']==('authorized' if n<47 else 'revoked') and
                   r['verified_live']==(n<=43) and r['denials']==dict(
                   execDenied=int(n>=43)+int(n>=46),fileOpenDenied=int(n>=44)+5*int(n>=48),
                   deviceAccessDenied=0,connectDenied=0),'signed history')
        denials=model['denied']
        g.need(len(denials)==8 and [(e['kind'],e['path']) for e in denials[:3]]==
               [(1,'/usr/local/cuda/bin/nvcc'),(2,'/etc/inputrc'),(1,'/usr/sbin/ip')] and
               all(e['kind']==2 for e in denials[3:]) and
               all(e['seen_early']==(i<2) for i,e in enumerate(denials)) and
               all(x['monotonic_ns']<y['monotonic_ns'] for x,y in zip(denials,denials[1:])),'denial history')
    if q['exit']==0:
        g.need(names==order and q['stages']=={stage:0 for stage in (
            'opened','identify','cache','grant','withhold','switch','transformers','vllm','restore','closed')}
            and q['restored'] and q['comparison']==h0.compare(rows[2]['result'],rows[3]['result']),"coverage")
    return dict(pods=len(rows),prompts=prompts,reports=len(reports),live=sum(r['verified_live'] for r in reports),
                fenced={r['engine']:retirement.validate(r['reports'],r['boundary'])
                        for r in rows if r['controller_verified']},
                sequence_exit=q['exit'],compute_usd=q['off']['computeUSD'],power=q['independent']['status'],
                hardware_binding_verified_by_replay=False)

if __name__=="__main__":
    for folder in (HERE,RESULT):inventory(folder)
    import probe_check as probe
    sim=json.loads((RESULT/'probe-simulation.json').read_bytes())
    g.need(sim['simulation'] and not sim['hardware'] and sim['files']==probe.PINS and
           sim['archive_sha256']==probe.ARCHIVE and
           [(r['flag'],r['warmup'],r['enter_warmup'],len(r['probe'])) for r in sim['cases']]==
           [(None,'full',True,1),(None,'skip',False,1),('0','full',False,0),('0','skip',False,0)],'offline experiment')
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(replay(json.loads((RESULT/'events.json').read_bytes()),Path(tmp)/'out'),sort_keys=True))
