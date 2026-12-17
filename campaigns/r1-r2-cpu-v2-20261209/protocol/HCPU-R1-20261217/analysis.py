"""Replay the closed kind rehearsal using only the public archive."""
from common import *
from collections import Counter, defaultdict
from statistics import mean
import csv,random,sys
def read(p):return json.loads(p.read_bytes())
def rows(p):
    with p.open('rb') as f:return [json.loads(v) for v in f]
def index(records,key):
    d={r[key]:r for r in records}
    check(len(d)==len(records),'duplicate '+key)
    return d
def interval(pairs):
    check(set(pairs)==set(range(1,11)),'ten whole batches required')
    check(all(len(x)==30 for x in pairs.values()),'30 pairs per batch')
    batch=[mean(pairs[i]) for i in range(1,11)]
    rng=random.Random(60001)
    sims=sorted(sum(rng.choices(batch,k=10))/10 for _ in range(10000))
    return dict(mean_ns=mean(batch),ci95_ns=[sims[249],sims[9749]],resamples=10000,units=10)
def paired(costs):
    pairs=defaultdict(dict)
    for r in costs:
        k=(r['phase'],r['rep'],r['lot'])
        check(r['arm'] not in pairs[k] and len(r['outputs'])==10,'arm/size')
        pairs[k][r['arm']]=r
    check(set(pairs)=={('main',i,b) for i in (1,2,3) for b in range(1,11)}|{('pilot',0,1),('pilot',0,2)},'cost matrix')
    out=defaultdict(list)
    refs=[]
    for (phase,i,b),pair in pairs.items():
        check(set(pair)=={'guard','control'},'cost pair')
        a,c=pair['guard'],pair['control']
        check({a['position'],c['position']}=={0,1},'order')
        for u,v in zip(a['outputs'],c['outputs']):
            check(u['id']==v['id'] and u['product']==v['product'],'matching')
            if phase=='main':
                refs.append(v['elapsed_ns'])
                out[b].append(u['elapsed_ns']-v['elapsed_ns'])
    r=interval(out)
    r.update(reference_ns=mean(refs),pilot_pairs=20,main_pairs=len(refs),requests=2*len(refs),label='CPU keyword fixture only, no Qwen tokens')
    return r
def audit(folder):
    a=rows(folder/'work.jsonl')
    check(a[0]['event']=='start' and a[-1]['event']=='finished','missing run boundary')
    check(read(folder/'done.json')['recreated']==10,'run interrupted')
    b=read(folder/'batches.json')
    docs={d['batch']:d['ids'] for d in b}
    check(len(b)==10 and len(set(d['ciphertext_sha256'] for d in b))==10 and len({v for batch in docs.values() for v in batch})==100,'batch set')
    pins=a[0]['pins'];image=read(folder/'image.json')
    pods=read(folder/'pods.json')
    check(len(pods)==7 and all(x['image']==image['digest'] and not x['restarts'] for x in pods.values()),'pod image')
    check(a[0]['id']['uid']==pods['work']['uid'] and a[0]['id']['image']==image['digest'],'worker pin')
    def group(event):return [r for r in a if r['event']==event]
    check(group('negative_access')==[dict(event='negative_access',peer_denied=True,opa_denied=True)],'OPA/peer negatives')
    decisions=index([v for v in rows(folder/'kbs.jsonl') if v['event']=='decision'],'id')
    verdicts=index([v for v in rows(folder/'verifier.jsonl') if v['event']=='verify'],'id')
    opa=index([v for v in rows(folder/'opa.jsonl') if v['event']=='opa'],'id')
    check(sum(v['result']==False for v in opa.values())==1,'negative policy')
    sessions={}
    def signed(b):
        s=b['s'];d=b['d']
        verify_ed(pins['decision'],d,b['d_sig'])
        verify_ed(pins['fixture'],b['fixture'],b['fixture_sig'])
        check(opa[digest(d)]['result'] and b['p']==derive(d),'derive')
        check(s['challenge'] and s['d_hash']==digest(d) and s['p_hash']==digest(b['p']),'hash mismatch')
        check(b['fixture']['binding']==bound(s),'challenge binding')
        check(s['session'] not in sessions and s['session']==d['session'],'session replay')
        sessions[s['session']]=b
    for s in group('session'):signed(s['bundle'])
    seen=set()
    def link(q,reply):
        code=digest(q)
        check(code not in seen and reply['id']==code,'request duplicate')
        check(decisions[code]==dict(event='decision',**reply),'KBS log')
        v=reply['verdict']
        check(verdicts[code]==dict(event='verify',id=code,**v),'verifier log')
        check(reply['delivered']==(v['valid'] is True and v['authorized_and_compliant'] is True),'dual verdict')
        seen.add(code)
    bycase=Counter()
    sessions_used=defaultdict(list)
    traces=index(group('kernel_fixture'),'marker')
    check(len(traces)==50,'kernel fixture count')
    for e in traces.values():
        check(e['start']<e['end'] and e['cgroup']==a[0]['id']['cgroup'] and e['errno']==int(e['op'].startswith('deny')),'kernel result')
        if e['op'].endswith('connect'):check(e['received']==(e['errno']==0),'witness')
    proof_hashes={digest(b['fixture']) for b in sessions.values()}
    for r in group('attempt'):
        q=r['query'];reply=r['reply'];t=r['t'];case=r['case'];sid=q['session']
        link(q,reply)
        s=sessions[sid]['s']
        check(q['identity']==a[0]['id'] and reply['live_uid']==q['identity']['uid'],'runtime context')
        check(r['presented_fixture'] in proof_hashes,'unknown fixture')
        check((r['presented_fixture']==digest(sessions[sid]['fixture']))==(case!='cross_session'),'fixture session')
        try:load(s['recipient']).verify(raw(r['pop']),canon(q),pss(),hashes.SHA256())
        except InvalidSignature:check(case=='wrong_recipient','unexpected proof failure')
        else:check(case!='wrong_recipient','expected bad proof')
        if q['arm']=='guard':
            try:verify_ec(s['t_pub'],t,r['signature'])
            except InvalidSignature:check(case=='bad_signature','unexpected T failure')
            else:check(case!='bad_signature','signature accepted')
        else:check(t is None and q['purpose']=='cost','missing T')
        check(reply['verdict']['reason']==EXPECTED[case],'wrong reason')
        check(r['documents']==(10 if reply['delivered'] else 0),'missing decryption')
        sessions_used[sid].append((q['lot'],reply['delivered']))
        if case in ('violation','revoke'):
            check(sessions_used[sid]==[(1,True),(2,True),(3,True),(4,False)],'fourth key')
            if case=='violation':
                check(t['state']=='VIOLATION' and t['operation']['op']=='deny-connect','violation')
                check(traces[t['operation']['marker']]==dict(event='kernel_fixture',**t['operation']),'link')
                check(reply['counterfactual']==dict(base_ok=True,delivered=False,request=reply['id'],would_release=True),'simulation')
        bycase[case]+=1
    old=a[0]['id']['uid'];uids={old}
    for i in range(10):
        row=read(folder/('recreate-%02d.json'%i))
        req=row['request'];obs=row['observation'];b=req['bundle'];signed(b)
        check(row['rep']==i and row['previous']==old==req['t']['uid'] and row['current'] not in uids,'new UID')
        old=row['current'];uids.add(old)
        check(old==obs['id']['uid']==obs['reply']['live_uid'],'actual UID')
        check(obs['reply']['verdict']['reason']=='pod.identity' and not obs['reply']['delivered'],'recreation')
        verify_ec(b['s']['t_pub'],req['t'],req['t_sig'])
        load(b['s']['recipient']).verify(raw(req['pop']),canon(req['query']),pss(),hashes.SHA256())
        link(req['query'],obs['reply'])
    check(seen==set(decisions)==set(verdicts),'orphan decision')
    got=Counter((r['family'],r['case'],r['rep'],r['got']) for r in group('result'))
    plan=Counter((f,c,i,EXPECTED[c]) for f,cs in FAMILIES.items() for c in cs if c!='recreate' for i in range(10))
    check(got==plan,'functional roster')
    check(len(group('withdrawal'))==10 and len(group('device_fixture'))==20,'device or withdrawal')
    check(len(group('classifications'))==100,'classifications')
    for r in group('classifications')+group('cost'):
        check([q['id'] for q in r['outputs']]==docs[r['lot']],'classification IDs')
        check((r['lot'],True) in sessions_used[r['session']],'missing grant')
    sigs=group('software_signature')
    check(len(sigs)==len({r['message']['challenge'] for r in sigs})==1000,'signature coverage')
    for i,r in enumerate(sigs):
        check(i==r['message']['index'] and r['elapsed_ns']>0,'signature sequence')
        verify_ec(r['key'],r['message'],r['sig'])
    return dict(scope='kind-only',hardware_qualified=False,h100_starts=0,variants=len(EXPECTED),functional=len(plan)+10,
        families=len(FAMILIES),decisions=len(seen),delivered=sum(int(v['delivered']) for v in decisions.values()),
        violations=bycase['violation'],revocations=bycase['revoke'],recreations=10,software_signatures=len(sigs),cpu=paired(group('cost')))
if __name__=='__main__':print(json.dumps(audit(Path(sys.argv[1])),sort_keys=True,indent=2))
