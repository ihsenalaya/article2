"""Private, read-only cross-check for the physical identity of each Q8 cycle."""
import base64
import hashlib
import json
from pathlib import Path
import argparse

def need(ok,reason):
    if not ok:
        raise ValueError(reason)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def digest(v):
    return sha(str(v).encode())

def get(p):
    need(p.is_file() and not p.is_symlink(),"missing or linked record")
    return json.loads(p.read_bytes())

def verify(wd,series,count):
    freeze=get(series/'freeze.json')
    schedule=get(wd/'q8-schedule.json')
    need(1<=count<=10 and sha((wd/'q8-schedule.json').read_bytes())==freeze['original_schedule_sha256']
         and len(schedule['rows'])==10 and schedule['rows']==freeze['cycles'],"schedule drift")
    prefix=series/('valid-%02d'%count)
    rows=[json.loads(line) for line in (prefix/'arms.jsonl').read_bytes().splitlines()]
    need(len(rows)==10*count and get(prefix/'manifest.json')['design_sha256']==freeze['design_sha256'],"public receipt count")
    result=[]
    challenges=set()
    for j,row in enumerate(schedule['rows'][:count],1):
        parent="D1-F-valid-%02d"%j
        physical="D1-Q8-valid-%02d"%j
        need(row['uid_slot']==physical and row['parent']==parent and row['previous_epoch']=='D1-Q7-valid-%02d'%j,"ancestry")
        spec=get(wd/physical)
        need(all(spec[k]==v for k,v in row.items()) and get(wd/(physical+'.rc'))==0,"reservation")
        end=get(wd/(physical+'.verified'))
        need(Path(end['folder']).name==end['folder'] and end['folder'].startswith('vllm-'),"folder")
        w=wd/end['folder']
        ctx=get(w/'transaction/expected')
        obs=get(w/'observation')
        uid=end['uid']
        need(get(w/'transaction/spec')==spec and get(w/'pod-record')['uid']==uid==ctx['uid']
             and spec['boot']==schedule['boot']==ctx['boot'] and digest(ctx['boot'])==freeze['boot_sha256']
             and sha(bytes.fromhex(ctx['decision_key']))==freeze['decision_pin_sha256'],"authority")
        need(end['lots']==10 and end['requests']==100 and end['tip']==get(w/'transaction/close')['chain']
             and get(w/'corroborated')['cuda_nvml_assignment'] is True and get(w/'comparison.json')['numerical_controls']==4,"assignment")
        for a,b in [('boot','Boot'),('node','Node'),('gpu','GPU'),('container_id','ContainerID'),
                    ('image','Image'),('pid','PID'),('leaf','Cgroup'),('uid','UID')]:
            need(str(ctx[a])==str(obs[b]),'observation '+a)
        p=get(w/'active')
        need(obs['RestartCount']==0 and p['spec']['enforcementMode']=='enforce' and
             p['metadata']['generation']==p['status']['appliedPolicyGeneration']==ctx['generation'] and
             str(ctx['leaf']) in p['status']['appliedCgroupIDs'] and
             [q['status'] for q in p['status']['conditions'] if q['type']=='EnforcementReady']==['True'],"enforcement")
        broker=w/'e10-broker'
        doc=get(broker/'enrollment.json')
        en=doc['enrollment']
        session=en['session']
        need(doc['session']==session['ID']==ctx['session'] and en['binding']==ctx['binding_hash'] and
             doc['recipient']==ctx['e10']['recipient'] and sha(base64.b64decode(doc['recipient'],validate=True))==session['Recipient'],'enrollment')
        for k,a in [('UID','uid'),('Assignment','assignment_hash'),('Cgroup','leaf'),('Decision','decision_hash'),
                    ('Policy','policy_hash'),('Generation','generation'),('Node','node'),('GPU','gpu')]:
            need(str(session[k])==str(ctx[a]),'enrollment '+k)
        # Native H0_SESSION labels the boot. The complete signed C2 enrollment
        # binds the Pod and recipient. Require fresh nonces across all lots.
        session_hash=sha(json.dumps(en,sort_keys=True,separators=(',',':')).encode())
        need(len(list(broker.glob("*.request")))==10,"request coverage")
        for i in range(10):
            req=get(broker/('%03d.request'%i))
            need(req['session']==session['ID'] and req['arm']=='guard' and
                 req['sequence']==req['lot']==i+1 and req['nonce'] and req['nonce'] not in challenges,'challenge reuse')
            challenges.add(req['nonce'])
        history=get(w/'end-to-end')
        tips=sorted(w.glob('archive/*/*.published.json'))
        need(len(history)==len(tips)>1,"chain length")
        monitor=set()
        for seq,(f,event) in enumerate(zip(tips,history),1):
            t=get(f)['status']
            need(event['sequence']==t['evidenceSequence']==seq and event['sha256']==sha(f.read_bytes()) and
                 event['valid'] is True and t['authorizationState']==event['authorization'],"report chain")
            for k,a in [('decision_hash','decisionHash'),('policy_hash','policyHash'),('leaf','cgroupID'),
                        ('uid','podUID'),('generation','policyGeneration')]:
                need(str(ctx[k])==str(t[a]),'T '+k)
            monitor.add(digest(t['monitorID']))
        need(len(monitor)==1 and history[-1]['authorization']=='revoked' and
             all(not any(get(w/('removed-0%d.json'%i)).values()) for i in range(2)),"retirement")
        for lot in range(1,11):
            a=rows[10*(j-1)+lot-1]
            need(a['slot']==parent+'-L-%02d'%lot and a['lot']==lot and a['cycle']==j
                 and a['arm']=='guard' and len(a['documents'])==10 and
                 all(a[key] is True for key in ('valid','authorized_and_compliant','delivered','decrypted','signature_verified')),"positive receipt")
        result.append(dict(slot=physical,design=parent,uid_sha256=digest(uid),container_sha256=digest(ctx['container_id']),
                     boot_sha256=digest(ctx['boot']),gpu_sha256=digest(ctx['gpu']),image_sha256=digest(ctx['image']),
                     stack_pin=ctx['stack_pin'],issuer_sha256=freeze['decision_pin_sha256'],agent_sha256=digest(ctx['agent_id']),
                     boot_label_sha256=digest(ctx['session']),session_sha256=session_hash,
                     recipient_sha256=session['Recipient'],attestation_nonce_sha256=digest(session['Nonce']),
                     enrollment_challenge_sha256=digest(en['challenge']),binding_sha256=en['binding'],
                     enrollment_file_sha256=sha((broker/'enrollment.json').read_bytes()),monitor_sha256=monitor.pop(),
                     generation=ctx['generation'],leaf=ctx['leaf'],decision_hash=ctx['decision_hash'],
                     policy_hash=ctx['policy_hash'],assignment_hash=ctx['assignment_hash'],
                     chain_sha256=sha((w/'end-to-end').read_bytes()),last_report_sha256=history[-1]['sha256'],
                     reports=len(history),verified_live=sum(e['verified_live'] is True for e in history),
                     verified_at_retirement=sum(e['verified_live'] is False for e in history),
                     revoked=True,empty_reads=2,grants=10,classified=100))
    for k in ('uid_sha256','container_sha256','session_sha256','leaf','assignment_hash','last_report_sha256','recipient_sha256','attestation_nonce_sha256',
              'enrollment_challenge_sha256','binding_sha256','enrollment_file_sha256'):
        need(len({r[k] for r in result})==count,'reused '+k)
    for k in ('issuer_sha256','image_sha256','gpu_sha256','stack_pin','boot_sha256','agent_sha256','boot_label_sha256'):
        need(len({r[k] for r in result})==1,'drift '+k)
    return dict(schema="E10-Q8-linkage/v1",cohort="Q8",cycles=result,
                private_limit="Record and hash linkage only. Cryptographic replay and enrollment checks require the archived source.",
                reports=sum(r['reports'] for r in result),distinct_pods=count,distinct_lot_nonces=len(challenges))

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive",type=Path)
    cli.add_argument("public_q8",type=Path)
    cli.add_argument("--count",type=int,default=10)
    args=cli.parse_args()
    print(json.dumps(verify(args.archive,args.public_q8,args.count),sort_keys=True,indent=2))
