"""Local schedule and evidence checks reused from the HCPU rehearsal."""
from common import *
from matrix import orders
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
def check_execution(log):
    from matrix import orders
    expected=list(orders())
    lengths={'valid':10,'revoke':3,'violation':3}
    sessions={r['bundle']['s']['session']:r['case'] for r in log if r['event']=='session'}
    check(Counter(v for v in sessions.values() if v in lengths)==Counter({v:10 for v in lengths}),'session count')
    grants=set()
    progress={s:0 for s,v in sessions.items() if v in lengths}
    endpoints=set()
    cost=[]
    used=set()
    for r in log:
        event=r['event']
        if event=='attempt':
            q=r['query']
            s=q['session']
            ix=q['lot']
            if r['reply']['delivered']:
                check((s,ix) not in grants,'duplicate grant')
                grants.add((s,ix))
            if s in progress:
                check(progress[s]==ix-1,'premature next request')
                if ix==4 and sessions[s]!='valid':
                    check(s not in endpoints and r['case']==sessions[s] and not r['reply']['delivered'],'fourth attempt')
                    endpoints.add(s)
        if event=='classifications':
            s=r['session']
            check(s in progress and r['lot']==progress[s]+1 and (s,r['lot']) in grants,'unmatched classification')
            check(len({u['id'] for u in r['outputs']})==len(r['outputs'])==10,'document count')
            progress[s]+=1
        if event=='cost':
            s=r['session']
            check(sessions[s]=='cost' and (s,r['lot']) in grants and s not in used,'cost grant')
            used.add(s)
            cost.append((r['phase'],r['rep'],r['lot'],r['position'],r['arm']))
    check(len(endpoints)==20 and all(n==lengths[sessions[s]] for s,n in progress.items()),'incomplete prerequisites')
    check(cost==expected,'execution differs from candidate order')
def witness(out,operations):
    sent=index([x for x in operations if x['op'].endswith('connect')],'marker')
    records=rows(out/'witness.jsonl')
    got=index([x for x in records if x['event']=='received'],'marker')
    seen=index([x for x in records if x['event']=='observed'],'marker')
    check(len(got)==20 and len(seen)==30 and set(seen)==set(sent),'witness count')
    check(set(got)=={k for k,v in sent.items() if v['op']=='connect'},'unexpected receipt')
    for k in sent:check(sent[k]['received']==seen[k]['received']==(k in got),'receipt mismatch')
    return len(got)
def reconcile(records):
    # The workload writes each result just after the operations on exactly one test session.
    session=None
    slots=[]
    for r in records:
        if r['event']=='session':
            if r['case'] in ('alternate','cost','recreate'):continue
            check(session is None,'previous variant interrupted')
            session=r['bundle']['s']['session']
            case=r['case']
            expected=r['bundle']['p']
            queries=[]; ops=[]; outputs=[]; revoke=[]; device=[]
        if r['event']=='attempt' and r['query']['purpose']=='functional' and r['case']!='recreate':
            q=r['query']
            check(q['session']==session and q['lot']==q['sequence']==len(queries)+1,'sequence')
            queries.append(r['case'])
        if r['event']=='kernel_fixture':
            if case=='violation':check(outputs==[1,2,3],'premature network stimulus')
            ops.append(r)
        if r['event']=='classifications':
            check(r['session']==session,'orphan outputs')
            outputs.append(r['lot'])
        if r['event']=='withdrawal':
            check(session==r['session'] and r['requested']<=r['confirmed'] and len(queries)==3 and outputs==[1,2,3],'withdrawal position')
            revoke.append(r)
        if r['event']=='device_fixture':
            check(session==r['session'] and r['paths']==expected['paths'] and len(ops)==1,'policy device binding')
            check(ops[0]['marker']==r['marker'] and ops[0]['errno']==r['errno'],'device evidence')
            device.append(r)
        if r['event']!='result':continue
        check(session and case==r['case'],'orphan case')
        if case in ('gpu_allow','gpu_deny'):
            check(len(device)==1 and bool(expected['paths'])==(case=='gpu_allow'),'permission')
            check([o['op'] for o in ops]==['open' if case=='gpu_allow' else 'deny-open'],'open evidence')
            want=[]
        elif case in ('violation','revoke'):
            want=['valid']*3+[case]
            if case=='violation':check([o['op'] for o in ops]==['connect','deny-connect','connect'],'positive controls')
            else:check(len(revoke)==1,'withdrawal')
        elif case=='valid':want=['valid']*10
        else:want=[case]
        check(queries==want,'request inventory')
        check(outputs==(list(range(1,11)) if case=='valid' else [1,2,3] if case in ('violation','revoke') else []),'document coverage')
        slots.append((r['rep'],r['family'],case))
        session=None
    check(session is None and slots==[(i,f,c) for i in range(10) for f,cs in FAMILIES.items() for c in cs if c!='recreate'],'functional order')
def check_cost(records):
    cases=[x for x in records if x['event']=='cost']
    check([(x['phase'],x['rep'],x['lot'],x['position'],x['arm']) for x in cases]==list(orders()),'randomization')
    calls=index([x['query'] for x in records if x['event']=='attempt' and x['query']['purpose']=='cost'],'session')
    check(set(calls)==set(index(cases,'session')) and len(calls)==64,'paired grants')
    for r in cases:
        q=calls[r['session']]
        check(q['arm']==r['arm'] and q['lot']==r['lot'] and q['sequence']==1,'cost arm')
        check(all(u['elapsed_ns']>0 and u['generated_tokens'] is None for u in r['outputs']),'CPU-only timings')
def verify_fields(records):
    sessions={r['bundle']['s']['session']:r for r in records if r['event']=='session'}
    nonces=set()
    challenges=set()
    mutations={'wrong_d':'d_hash','wrong_p':'p_hash','wrong_uid':'uid','wrong_generation':'generation',
        'wrong_node':'node','wrong_cgroup':'cgroup','wrong_lot':'lot','stale_sequence':'sequence','wrong_challenge':'nonce'}
    for r in sessions.values():
        b=r['bundle']
        s=b['s']
        check(s['challenge'] not in challenges,'reused session challenge')
        challenges.add(s['challenge'])
        f=b['fixture']
        case=r['case']
        check(f['certified']==(case!='uncertified') and f['pcr']==(case!='unapproved_boot')
              and f['assigned']==(case!='unassigned_gpu'),'incorrect fixture stimulus')
        check(f['session']==s['session'] and f['t_key']==s['t_pub'] and f['kind']=='SOFTWARE_FIXTURE_ONLY','signer')
    for r in records:
        if r['event']!='attempt':continue
        q,t,case=r['query'],r['t'],r['case']
        check(q['nonce'] not in nonces and q['nonce'] not in challenges,'reused request challenge')
        nonces.add(q['nonce'])
        start=r['reply']['received']
        check(0<=start-q['issued']<=15_000_000_000 and start<=r['reply']['finished'],'request interval')
        active=sessions[q['session']]
        check(active['purpose']==q['purpose'] and active['arm']==q['arm'],'wrong arm')
        b=active['bundle']
        s=b['s']
        check(b['d']['identity']==q['identity'] and b['p']['mode']=='enforce','context')
        check((start-b['fixture']['issued']>120_000_000_000)==(case=='stale_gpu'),'GPU age')
        if t is None:continue
        expected={k:q[k] for k in ('session','nonce','lot','sequence')}
        expected.update({k:b['p'][k] for k in ('uid','node','generation','cgroup')})
        expected.update(d_hash=s['d_hash'],p_hash=s['p_hash'],recipient=s['recipient'],fixture_hash=digest(b['fixture']))
        check({k for k in expected if t[k]!=expected[k]}==({mutations[case]} if case in mutations else set()),'wrong mutation')
        check(t['state']=={'violation':'VIOLATION','incomplete':'INCOMPLETE'}.get(case,'COMPLIANT'),'T state')
        check((start-t['heartbeat']>15_000_000_000)==(case=='expired'),'T age')
