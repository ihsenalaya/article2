"""Descriptive public replay. Never delegate a key release to a replay."""
from pathlib import Path
import tempfile
import sys
import json
from datetime import datetime
HERE=Path(__file__).resolve().parent
RESULT=HERE.parents[1]/"experiments"/"HCPU"/HERE.name
sys.path.insert(0,str(HERE))
import assemble11
import retirement
import guard6 as g
from replay import inventory

def check_release(q):
    at=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
    off=q['off']
    g.need(q['independent']['status']==off['state']=='PowerState/deallocated' and
           at(q['created'])<at(off['at'])<=at(q['independent']['at'])<=at(q['cap']),"release")
    g.need((at(q['cap'])-at(q['created'])).total_seconds()==3600 and
           (at(q['cap'])-at(q['guard'])).total_seconds()>=900 and
           abs((at(off['at'])-at(q['created'])).total_seconds()-off['seconds'])<=1 and
           abs(off['computeUSD']-6.98*off['seconds']/3600)<1e-4 and off['computeUSD']<=7.00,"budget")

def check_reports(rows):
    reports=[]
    for row in rows:
        signed=row["signatures"]
        if signed is not None:
            g.need(signed==dict(hardware_verified=False,may_release=False,signatures_consistent=True),"bundle scope")
        for i,r in enumerate(row['reports'],1):
            g.need(r["sequence"]==i and g.SHA.fullmatch(r["sha256"]) and r["verification"]["signature_verified"] is True and
                   r["valid"]==r["verification"]["valid"] and r["compliant"]==r["verification"]["authorized_and_compliant"] and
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
    build=assemble11.build(root)
    g=assemble11.load_guard(root)
    g.need(all(q['frozen'][n]==sha for n,sha in build.items()),"frozen code")
    g.need(q['schema']=="H0-A11/1" and q['profile']==g.PROFILE,"profile")
    g.need(all(q['cache'][f] is True for f in ('secure_boot','cc','v2','model_checked')) and
           q['cache']['image']['verified'] and g.IMAGE.endswith(q['cache']['image']['manifest']),"cache")
    rows=q["rows"]
    for k in ('id','workload_uid_sha256','leaf','container_sha256'):
        g.need(len({r[k] for r in rows})==len(rows),"duplicate "+k)
    g.need(len({r['gpu_sha256'] for r in rows})==1,"device drift")
    reports=check_reports(rows)
    challenges=[]
    for row in rows:
        g.need(row['proofs'] and len(row['proofs'])==row['independent_reattestations']+1,
               'missing proof')
        for p in row['proofs']:
            g.need(all(g.SHA.fullmatch(x) for x in p.values()),'digest')
            challenges.append(p['challenge_sha256'])
        g.need(row['proofs'][0]['evidence']==row['commitments']['bundle'],'first bundle')
    g.need(len(set(challenges))==len(challenges),'challenge repetition')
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
        pin=(root/'stack-pin').read_text()
        g.need(r['launch']==dict(guard_sha256=build['guard6.py'],held_checked=True,
               requested=dict(g.RUNTIME,**g.env(pin))) and r['profile']==g.PROFILE,'unverified profile')
        if r['result'] is not None:
            g.validate_result(r['engine'],r['result'],h0)
            prompts[r['engine']]=len(r['result']['labels'])
        if r['command_status']==0:
            g.need(r['result'] is not None and r['controller_verified'] and r['reports'] and not r['denied'] and
                   r['signatures'] and r['lifecycle']==[dict(state='created',pid=r['pid'],at=r['lifecycle'][0]['at'])],
                   "protected model")
            if r['engine']=='vllm':
                g.need(r['markers']==dict(client=True,backend=True,version=True,skipped=True,cc_copy=True),"backend")
    if q['exit']!=0:
        g.need(q['restored'] and q['restored']<q['off']['at'] and q['stages'].get('closed')==0 and
               any(v!=0 for v in q['stages'].values()) and q['comparison'] is None,'unresolved hold')
        g.need(names==order[:len(names)] and rows[-1]['command_status']!=0,'unrecorded failure')
    if q['exit']==0:
        g.need(names==order and q['stages']=={stage:0 for stage in (
            'opened','identify','cache','grant','withhold','switch','transformers','vllm','restore','closed')}
            and q['restored'] and q['comparison']==h0.compare(rows[2]['result'],rows[3]['result']),"coverage")
        g.need(all(not t['loss_unknown'] and not t['dropped'] for t in reports),'reported loss')
        g.need(all(not any(t['denials'].values()) for r in rows[2:] for t in r['reports']),'model denial')
    corroborated=[]
    for r in rows[2:]:
        witness=r['output_witness']
        if r['command_status']!=0:
            g.need(witness is None,'unresolved output witness')
            continue
        c=r['commitments']
        g.need(witness and witness['corroborated'] is True and witness['release'] is False
               and witness['vendor_signed_scheduler_identity'] is False and witness['live_pid']==r['pid']
               and witness['leaf']==r['leaf'] and witness['gpu_sha256']==r['gpu_sha256']
               and witness['assignment']==c['mapping'] and witness['result']==c['result']
               and witness['evidence']==c['postflight/bundle'] and witness['verdict']==c['postflight/external']
               and g.SHA.fullmatch(witness['report_sha256']) and g.SHA.fullmatch(witness['challenge_sha256'])
               and witness['challenge_sha256'] not in challenges,'missing output challenge')
        challenges.append(witness['challenge_sha256'])
        for name in ('checkpoint-start','checkpoint-finish','corroborated','postflight/cuda','postflight/nvml',
                     'postflight/session','postflight/record','postflight/nras/fixture.json','postflight/salt'):
            g.need(g.SHA.fullmatch(c[name]),'missing witness input')
        steps=[e['event'] for e in r['timeline']]
        g.need(steps.count('result-attested')==1 and steps.index('archived')<steps.index('result-attested'),
               'attestation order')
        corroborated.append(r['engine'])
    if q['exit']==0:
        g.need(corroborated==order[2:] and all(r['valid'] for r in reports)
               and all(r['command_status']==0 and r['cleanup'] for r in rows),'coverage')
    for row in rows[2:]:
        if not row['controller_verified']:continue
        end=row['termination']
        g.need(end['receipt'] is True and end['output']==row['commitments']['result']
               and end['stream_sha256']==row['commitments']['exit-stream']
               and all(g.SHA.fullmatch(row['commitments'][f]) for f in ('device-sampled','sampling-pod','exit-stream'))
               and 0<end['sample_sequence']<=row['boundary']['high_water'],'retirement evidence')
        steps=[e['event'] for e in row['timeline']]
        ordered=['verified-before-exec','protected-launch','device-sampled','sentinel','result-fenced',
                 'archived','termination-confirmed','result-attested']
        g.need(all(steps.count(e)==1 for e in ordered) and [e for e in steps if e in ordered]==ordered,'wrong order')
        g.need(all(t['valid'] for t in row['reports']) and not row['denied'],'terminal denial')
    if q['exit']==0:
        g.need(q['restored']<q['off']['at'] and q['comparison']['numerical_controls']==4
              and prompts==dict(transformers=4,vllm=4) and all('hold' not in row for row in rows),'strict closure')
    return dict(pods=len(rows),corroborated=corroborated,
                signatures=sum(t['verification']['signature_verified'] for t in reports),
                valid=sum(t['valid'] for t in reports),H0_controls_passed=q['exit']==0,
                prompts=prompts,reports=len(reports),live=sum(r['verified_live'] for r in reports),
                fenced={r['engine']:retirement.validate(r['reports'],r['boundary'])
                        for r in rows if r['controller_verified']},
                sequence_exit=q['exit'],compute_usd=q['off']['computeUSD'],power=q['independent']['status'],
                hardware_binding_verified_by_replay=False)

def check_historical_receipts(q,nr):
    records=nr['records']
    expected={}
    for row in q['rows']:
        for i,proof in enumerate(row['proofs']):
            expected[proof['challenge_sha256']]=(row['id'],'initial' if i==0 else 'renewal',proof['evidence'])
        proof=row['output_witness']
        if proof:
            g.need(proof['challenge_sha256'] not in expected,'repeated output challenge')
            expected[proof['challenge_sha256']]=(row['id'],'postflight',proof['evidence'])
    g.need(not nr['live_device_rechecked'] and not nr['key_release'] and len(records)==len(expected)
           and nr['total_signatures']==2*len(records),'appraisal count')
    g.need(len({r['response_sha256'] for r in records})==len(records),'duplicate response')
    for r in records:
        g.need(r['checked_signatures']==2 and expected.pop(r['challenge_sha256'],None)==
            (r['id'],r['phase'],r['evidence']) and all(g.SHA.fullmatch(r[k]) for k in (
                'response_sha256','signer_spki_sha256','record_sha256','timing_sha256')),'appraisal mismatch')
    g.need(not expected,'unmatched challenge')

if __name__=="__main__":
    for folder in (HERE,RESULT):inventory(folder)
    check_historical_receipts(json.loads((RESULT/'events.json').read_bytes()),json.loads((RESULT/'nras.json').read_bytes()))
    from summarize11 import csv_report
    g.need(csv_report(json.loads((RESULT/'events.json').read_bytes()))==(RESULT/'counts.csv').read_bytes(),'counts')
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(replay(json.loads((RESULT/'events.json').read_bytes()),Path(tmp)/'out'),sort_keys=True))
