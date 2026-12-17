"""Independent cross-checks on archived outputs. Never decrypt or load a private key."""
from analysis import audit,rows,read,check,index,Counter,Path,EXPECTED,FAMILIES,defaultdict,json,sys,digest
from matrix import orders,plan
import hashlib,csv,io,statistics
HERE=Path(__file__).resolve().parent
def table(header,records):
    f=io.StringIO()
    w=csv.writer(f,lineterminator='\n')
    w.writerow(header)
    w.writerows(records)
    return f.getvalue().encode()
def loss(out,last):
    event=read(out/'resilience.json')
    r=event['receipt']
    c=event['connection_loss']
    check(event['out_of_count'] is True and c['request']==r['id'] and r['live_uid']==last,'fault identity')
    check(r['delivered'] and c['count_after']==c['count_before']+1 and c['lost_response'] is True,'one consumed request')
    check(c['replay']=='spent' and c['observed_decryption'] is None,'unobserved decryption')
    check(c['duplicate_session']==c['no_client_cert']=='rejected','access negatives')
    f=event['local_preflight']
    check(not f['attested'] and not f['proof_of_assignment'],'hardware substitution')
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
            if r['case'] in ('alternate','cost'):continue
            check(session is None,'previous variant interrupted')
            session=r['bundle']['s']['session']
            case=r['case']
            expected=r['bundle']['p']
            queries=[]; ops=[]; outputs=[]; revoke=[]; device=[]
        if r['event']=='attempt' and r['query']['purpose']=='functional':
            q=r['query']
            check(q['session']==session and q['lot']==q['sequence']==len(queries)+1,'sequence')
            queries.append(r['case'])
        if r['event']=='kernel_fixture':ops.append(r)
        if r['event']=='classifications':
            check(r['session']==session,'orphan outputs')
            outputs.append(r['lot'])
        if r['event']=='withdrawal':
            check(session==r['session'] and r['requested']<=r['confirmed'] and len(queries)==3,'withdrawal position')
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
        check(outputs==(list(range(1,11)) if case=='valid' else []),'document coverage')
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
def reconcile_archive(out):
    summary=audit(out)
    records=rows(out/'work.jsonl')
    reconcile(records)
    verify_fields(records)
    check_cost(records)
    start=read(out/'pods.json')
    end=read(out/'final-pods.json')
    for i in range(10):
        request=read(out/('issued-%02d.json'%i))
        actual=read(out/('recreate-%02d.json'%i))
        check(request==actual['request'] and 0<=actual['observation']['reply']['received']-request['query']['issued']<=15_000_000_000,'replay age')
    last=read(out/'recreate-09.json')['current']
    check(set(start)==set(end) and all(end[k]['restarts']==0 and end[k]['image']==start[k]['image']
          and end[k]['uid']==(last if k=='work' else start[k]['uid']) for k in start),'service continuity')
    check(len(set(x['uid'] for x in start.values()))==7,'pod identities')
    data=read(out/'batches.json')
    sources=read(out.parent/'source_check.json')
    check([s['id'] for s in sources]==[i for b in data for i in b['ids']] and all(s['product_match'] for s in sources),'CFPB provenance')
    inputs=hashlib.sha256((HERE/'inputs.json').read_bytes()).hexdigest()
    check(all(r['bundle']['d']['model_sha256']==inputs for r in records if r['event']=='session'),'input manifest drift')
    loss(out,last)
    check(read(out/'resilience.json')['connection_loss']['count_before']==summary['decisions'],'fault isolation')
    check(read(out/'closure.json')['kind_removed'] and read(out/'closure.json')['cluster']==read(out/'reserved.json')['cluster'],'local cleanup')
    summary['independent_receipts']=witness(out,[r for r in records if r['event']=='kernel_fixture'])
    summary['products_verified']=len(sources)
    summary['fault_outside_count']=True
    summary['software_signature_median_ns']=statistics.median(r['elapsed_ns'] for r in records if r['event']=='software_signature')
    summary['main_elapsed_s']=(read(out/'done.json')['finish']-read(out/'reserved.json')['start'])/1e9
    return summary,records
def products(out):
    summary,a=reconcile_archive(out)
    counts=Counter(r['case'] for r in a if r['event']=='result')
    counts['recreate']=summary['recreations']
    cases=table(['family','software_case','expected_reason','observed_qualified','planned','hardware_observations'],
                [(f,c,EXPECTED[c],counts[c],10,0) for f,cs in FAMILIES.items() for c in cs])
    grants={r['query']['session']:r['grant_ns'] for r in a if r['event']=='attempt' and r['query']['purpose']=='cost'}
    costs=table(['phase','rep','batch','order','arm','grant_roundtrip_ns','batch_completion_ns','keyword_ns','documents'],
        [(r['phase'],r['rep'],r['lot'],r['position'],r['arm'],grants[r['session']],r['elapsed_ns'],sum(x['elapsed_ns'] for x in r['outputs']),len(r['outputs']))
        for r in a if r['event']=='cost'])
    encode=lambda q:(json.dumps(q,sort_keys=True,indent=2)+'\n').encode()
    return {'summary.json':encode(summary),'variants.csv':cases,'pairs.csv':costs,'proposed-plan.json':encode(plan())}
if __name__=='__main__':
    out=Path(sys.argv[1])
    for name,value in products(out).items():
        target=out.parent/name
        if sys.argv[2:]==['--write']:
            with target.open('xb') as f:f.write(value)
        else:check(target.read_bytes()==value,'table drift '+name)
        print(name,hashlib.sha256(value).hexdigest())
