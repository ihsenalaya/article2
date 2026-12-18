"""Join actual redacted CPU traces. Never count them as hardware measurements."""
from inventory import *
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'H100-R3-20261217'))
from bridge import proof_context,evaluate_chain

def audit(out):
    m=read(out/'run.json')
    closure=read(out/'closure.json')
    for f,expected in m['code'].items():
        check(Path(f).name==f,'source name')
        folder=HERE if f in ('client.py','service.py','bridge.py','common.py','matrix.py') else HERE.parent/('HCPU-R1-20261217' if f in ('fixture.py','policy.rego') else 'H100-R3-20261217')
        check(hashlib.sha256((folder/f).read_bytes()).hexdigest()==expected,'loaded source changed')
    check(closure['removed'] and m['scope']=='isolated-docker-cpu','scope/closure')
    check(set(closure['states'])==set('opa bao issuer signer verifier kbs witness work'.split()),'roles')
    for role,x in closure['states'].items():
        check(x['image']==m['image'] and x['restarts']==0 and not x['oom'] and x['exit']==0,'process state')
        check(x['status']==('exited' if role=='work' else 'running'),'stopped service')
    a=rows(out/'work.jsonl')
    def group(tag):return [r for r in a if r['event']==tag]
    def service(role,tag):return index([r for r in rows(out/(role+'.jsonl')) if r['event']==tag],'id')
    check(a[0]['event']=='start' and a[-1]['event']=='finished','run boundaries')
    check(group('negative_access')==[dict(event='negative_access',peer_denied=True,opa_denied=True)],'unauthorized clients')
    check_execution(a)
    reconcile(a)
    check_cost(a)
    verify_fields(a)
    paired_result=paired(group('cost'))
    docs=read(out/'catalog.json')
    check(len(docs)==10 and len(set(k for d in docs.values() for k in d['ids']))==100,'corpus coverage')
    source=read(HERE.parents[1]/'experiments/HCPU/HCPU-R1-20261217/kind/batches.json')
    check([docs[str(i)]['ids'] for i in range(1,11)]==[d['ids'] for d in source],'dataset identity')
    pins=a[0]['pins']
    opa=service('opa','opa')
    check(sum(v['result'] is False for v in opa.values())==1,'OPA')
    sessions={}
    for r in group('session'):
        b=r['bundle']
        s=b['s']
        check(s['session'] not in sessions and s['session']==b['d']['session']==b['fixture']['session'],'binding')
        check(s['variant']==r['case'] and s['arm']==r['arm'] and s['purpose']==r['purpose'],'scope')
        verify_ed(pins['decision'],b['d'],b['d_sig'])
        verify_ed(pins['fixture'],b['fixture'],b['fixture_sig'])
        check(b['p']==derive(b['d']) and opa[digest(b['d'])]['result'] is True,'D/P')
        check(s['d_hash']==digest(b['d']) and s['p_hash']==digest(b['p']) and bound(s)==b['fixture']['binding'],'attestation binding')
        sessions[s['session']]=b
    check(len(set(x['s']['recipient'] for x in sessions.values()))==len(sessions)==len(set(x['s']['t_pub'] for x in sessions.values())),'key reuse')
    receipts=service('kbs','decision')
    reserved=service('kbs','reserved')
    verified=service('verifier','verify')
    cf=service('verifier','without_T')
    seen=index(group('received_decision'),'id')
    traces=index(group('kernel_fixture'),'marker')
    check(len(traces)==50 and witness(out,list(traces.values()))==20,'witness coverage')
    for t in traces.values():
        check(t['errno']==int(t['op'].startswith('deny')) and t['start']<t['end'] and t['cgroup']==a[0]['id']['cgroup'],'kernel effect')
        if t['op'].endswith('connect'):check(t['received']==(t['errno']==0),'witness effect')
    done=set()
    violations=set()
    blocked=set()
    grants=set()
    sims=[]
    prior={}
    bycase=Counter()
    for r in group('attempt'):
        q,v=r['query'],r['reply']
        case=r['case']
        code=digest(q)
        sid=q['session']
        b=sessions[sid]
        check(code not in done and sid not in blocked and code==v['id'],'replay after refusal')
        done.add(code)
        check(q['variant']==b['s']['variant'] and q['box_digest']==docs[str(q['lot'])]['box_digest'],'slot or ciphertext')
        check((q['identity']['uid']!=v['live_uid'])==(case=='recreate'),'UID')
        check(receipts[code]==dict(event='decision',**v) and seen[code]['delivered']==v['delivered'],'KBS receipt')
        check(reserved[code]==dict(event='reserved',id=code,lot=q['lot'],sequence=q['sequence'],received=v['received']),'reservation')
        verdict=v['verdict']
        check(verified[code]==dict(event='verify',id=code,**verdict) and verdict['reason']==EXPECTED[case],'independent decision')
        check(v['delivered']==(verdict['valid'] is True and verdict['authorized_and_compliant'] is True)==(case=='valid'),'two flags')
        check(r['documents']==(10 if v['delivered'] else 0) and 'wrapped' not in v,'delivery')
        check((r['presented_recipient']!=b['s']['recipient'])==(case=='wrong_recipient'),'recipient')
        load(r['presented_recipient']).verify(raw(r['pop']),canon(q),pss(),hashes.SHA256())
        t=r['t']
        if q['arm']=='guard':
            try:verify_ec(b['s']['t_pub'],t,r['signature'])
            except InvalidSignature:check(case=='bad_signature','T signature invalid')
            else:check(case!='bad_signature','missing negative signature')
            context=proof_context(b,q)
            if case=='cross_session':
                check(r['presented_fixture'] in {digest(x['fixture']) for x in sessions.values()} and r['presented_fixture']!=context['fixture'],'fixture substitution')
                context['fixture']=r['presented_fixture']
            check(t['context']==context,'report request binding')
            p=prior.get(sid,dict(previous_digest='',report_sequence=0))
            evaluate_chain(p,t)
            check(t['report_sequence']==100+q['sequence'],'distinct sequences')
            prior[sid]=dict(previous_digest=digest(t),report_sequence=t['report_sequence'])
        else:check(q['purpose']=='cost' and t is None,'control scope')
        if v['delivered']:grants.add((sid,q['lot']))
        else:blocked.add(sid)
        if case in ('violation','revoke'):
            check(q['lot']==4 and {(sid,j) for j in (1,2,3)}<=grants and not v['delivered'],'fourth lot')
            if case=='violation':
                violations.add(code)
                op=t['operation']
                check(op['op']=='deny-connect' and op['errno']==1 and op['received'] is False and traces[op['marker']]==dict(event='kernel_fixture',**op),'effect attribution')
                check(verdict['valid'] and not verdict['authorized_and_compliant'] and verdict['base_ok'] and cf[code]['base_ok'] and v['counterfactual']==dict(base_ok=True,delivered=False,request=code,would_release=True),'matched counterfactual')
            else:check('counterfactual' not in v,'wrong simulation')
            sims.append(dict(case=case,request_sha256=code,lot=4,classified_before=30,delivered=v['delivered'],decrypted_documents=r['documents'],reason=verdict['reason'],simulated_without_T=v.get('counterfactual',{}).get('would_release')))
        bycase[case]+=1
    check(done==set(seen)==set(receipts)==set(reserved)==set(verified) and violations==set(cf),'orphan event')
    check(len(group('replay_rejected'))==len(set(r['id'] for r in group('replay_rejected')))==10,'one-time nonce')
    check(len(group('uid_fixture'))==bycase['recreate']==10,'UID simulation')
    check(Counter((r['rep'],r['case'],r['got']) for r in group('result'))==Counter((i,v,EXPECTED[v]) for vs in FAMILIES.values() for v in vs if v!='recreate' for i in range(10)),'functional result identities')
    check(sorted(r['rep'] for r in group('uid_fixture'))==list(range(10)),'replacement fixture order')
    check(len(grants)==224 and len(blocked)==210 and len(done)==434,'total releases')
    outputs=group('classifications')+group('cost')
    check(Counter((r['session'],r['lot']) for r in outputs)==Counter(grants),'orphan classification')
    for r in outputs:
        check([q['id'] for q in r['outputs']]==docs[str(r['lot'])]['ids'],'per-document reconciliation')
    check(len(sims)==20 and len(cf)==10,'fault scenarios')
    sign=group('software_signature')
    check(len(sign)==len(set(r['message']['challenge'] for r in sign))==1000,'additional signatures')
    for i,r in enumerate(sign):
        check(i==r['message']['index'],'signature order')
        verify_ec(r['key'],r['message'],r['sig'])
    return dict(scope='CPU software only, no E10 hardware observations',software_cases=len(group('result'))+len(group('uid_fixture')),variants=24,software_uid_changes=len(group('uid_fixture')),verified_decisions=len(done),signed_report_sessions=len(prior),signed_report_attempts=sum(r['t'] is not None for r in group('attempt')),expected_bad_signatures=bycase['bad_signature'],real_test_key_deliveries=len(grants),rejected_requests=len(blocked),functional_documents=sum(len(r['outputs']) for r in group('classifications')),pilot_pairs=paired_result['pilot_pairs'],main_pairs=paired_result['main_pairs'],counterfactual_no_release=len(cf),denied_fourth_key_after_violation=bycase['violation'],denied_fourth_key_after_withdrawal=bycase['revoke'],software_signatures=len(sign),test_replays_rejected=len(group('replay_rejected')),witness_positive=20,network_denied_fixture=10,elapsed_s=round((closure['finished']-m['start'])/1e9,3),cleanup=closure['removed'],hardware_trials=0),sims
if __name__=='__main__':
    data,cases=audit(Path(sys.argv[1]))
    print(json.dumps(data,indent=2,sort_keys=True))
    if len(sys.argv)>2:
        out=Path(sys.argv[2])
        out.mkdir(exist_ok=True,parents=True)
        for name,value in [('summary',data),('lot4',cases)]:
            with (out/(name+'.json')).open('xb') as f:f.write((json.dumps(value,indent=2,sort_keys=True)+'\n').encode())
