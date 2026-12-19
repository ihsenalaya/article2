"""A3 acquisition replay with no infrastructure dependency."""
import base64,csv,hashlib,io,json,re,struct,tarfile,tempfile,collections
from pathlib import Path
import plan,linkage, timing, pilot, a3_analysis
HERE=Path(__file__).resolve().parent
def need(ok,why):
    if not ok: raise ValueError(why)
def get(p):
    def unique(items):
        need(len(dict(items))==len(items),'duplicate key')
        return dict(items)
    return json.loads(p.read_bytes(),object_pairs_hook=unique)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def read_tar(p,folder,expected=None):
    seen={}
    with tarfile.open(p,'r:gz') as raw:
        for m in raw:
            name=m.name.removeprefix('./')
            if m.isdir() and name in ('.','clocks'):continue
            need(m.isfile() and re.fullmatch(r'(?:clocks/)?[a-zA-Z0-9._-]+',name)
                 and name not in seen and '..' not in name and m.size<50000000,'archive member')
            data=raw.extractfile(m).read()
            fn=folder/name
            fn.parent.mkdir(exist_ok=True)
            with fn.open('xb') as f:f.write(data)
            seen[name]=sha(data)
    if expected is not None:need(seen==expected,'archive inventory')
    return seen

def single(records,label):
    need(len(records)==1,label)
    return records[0]

def pick_log(records,lines):
    found=[]
    for r in records:
        if r['kind']=='log' and r['status']==200:
            for x in base64.b64decode(r['bytes_b64'],validate=True).splitlines():
                if x.startswith(b'{'):
                    try:json.loads(x)
                    except ValueError:continue
                    found.append(x.decode())
    other=[s.split(' ',3)[3] for s in lines if ' stdout F {' in s]
    need(len(set(found))<=1 and len(other)<=1,'ambiguous log')
    need(found or other,'launcher log unavailable')
    if other and found:need(other[0]==found[0],'different API and CRI logs')
    return json.loads((found or other)[0]),dict(api=bool(found),cri=bool(other),reads=len(records))

def inspect(folder,req,pre,setup):
    code=req['id']
    n=req['concurrency']
    boot=pre['worker_boot']
    ns='run-rgs-a3-'+code
    build=get(HERE/'build.json')
    need(digest(HERE/'launcher/main.go')==build['launcher_source'] and build==pre['build'],'launcher source')
    need(req['namespace']==ns and re.fullmatch('[a-f0-9]{12}',code),'wave identity')
    need(req['launcher']==build['tag'] and req['workload']==pre['workload'],'pinned images')
    need(req['names']==[f'rgs-a3-{code}-{i:03d}' for i in range(n)],'Pod roster')
    need(req['generation']=='current-verified-for-uid' and req['interval_ms']==100 and pre['hosts'][pilot.NODE]['boot']==boot,'protocol')
    state=get(folder/'before.json')
    need(state['agent']==setup['agent'] and state['cpu']==2 and state['online']=='0-1'
         and state['boot']==boot and len(state['connectivity'])==2,'initial worker')
    tail=get(folder/'at-end.json')
    need(tail['agent']==state['agent'] and tail['capacity']['cpu']==2 and tail['capacity']['online']=='0-1'
         and tail['capacity']['boot']==boot and state['connectivity'][pilot.NODE]==[pilot.NODE,boot],
         'worker after collection')
    a=get(folder/'ready.json')
    z=get(folder/'finish.json')
    need(a['id']==code and a['boot']==boot and len(z['owned'])==n,'scope')
    clocks=timing.assess(folder,[[a['mono_ns'],z['mono_ns']]],boot,pre['pilot_boot'])
    lines=[json.loads(line) for line in (folder/'pilot.jsonl').read_bytes().splitlines()]
    def by(kind):return [r for r in lines if r['kind']==kind]
    def group(kind,meta=False):
        items=by(kind)
        d={(r['metadata'] if meta else r)['name']:r for r in items}
        need(len(items)==len(d)==n and set(d)==set(req['names']),'incomplete '+kind)
        return d
    need(single(by('start'),'start')['boot']==single(by('closed'),'end')['boot']==pre['pilot_boot']
         and not by('api_error') and not by('error'),'pilot')
    created=group('created')
    decisions=group('decisions',True)
    bound=group('bound')
    policies=group('policies',True)
    def pods(kind):
        pp=single(by(kind),kind)['pods']
        d={p['metadata']['name']:p for p in pp}
        need(len(d)==len(pp)==n and set(d)==set(created),'Pods '+kind)
        return d
    first,final=pods('observed'),pods('final')
    need(len({p['uid'] for p in created.values()})==n,'repeated UID')
    signed=single(by('batch'),'batch')
    need(signed['items']=={k:v['uid'] for k,v in created.items()},'signing subjects')
    rows=[];details=[]
    for name in req['names']:
        data=created[name]
        uid=data['uid']
        want=pilot.manifest(req,name)
        need(sha(json.dumps(want,sort_keys=True).encode())==data['spec_sha256'] and
             data['init']['args']==want['spec']['initContainers'][0]['args']
             and data['init']['image']==req['launcher'],'launcher options')
        launch=[]
        for pod in (first[name],final[name]):
            need(pod['metadata']['uid']==uid and pod['metadata']['namespace']==ns and pod['node']==pilot.NODE
                 and pod['status']['phase']=='Running','workload not running')
            init=single(pod['status']['initContainerStatuses'],'launcher')
            work=single(pod['status']['containerStatuses'],'workload')
            need(work['name']=='workload' and 'running' in work['state'] and work['restartCount']==0,'workload')
            need(init['name']=='launcher' and init['restartCount']==0 and init['state']['terminated']['exitCode']==0
                 and init['imageID'].split('@')[-1] in (build['digest'],build['image_id']),'launcher identity')
            launch.append(init['containerID'])
        need(launch[0]==launch[1] and launch[0].startswith('containerd://'),'container changed')
        cid=launch[0].split('://')[1]
        life=linkage.correlate(a,z,uid,cid)
        need(z['owned'][cid]['pod']==name,'Pod lifecycle')
        rec,reads=pick_log([r for r in by('log')+by('log_error') if r['name']==name],z['logs'].get(cid,[]))
        dec=decisions[name]
        pol=policies[name]
        meta=pol['metadata'];spec=pol['spec'];status=pol['status']
        g=meta['generation']
        need(type(g)==int and g>0 and spec['enforcementMode']=='audit'
             and spec['binding']['decisionVersion']==1 and status['verificationStatus']=='Verified'
             and g==status['observedGeneration'] and
             any(c['type']=='EnforcementReady' and c['status']=='True' and c.get('observedGeneration')==g
                 for c in status['conditions']),'verified generation for binding')
        need(rec['time_namespace']==pre['hardware'][-1] and life['container_create_seen_raw_ns'],
             'clock namespace or container creation')
        need(dec['metadata']['uid']==bound[name]['metadata']['uid']
             and bound[name]['status']==dec['status']['decision']=='allow'
             and dec['metadata']['namespace']==ns==meta['namespace'],'identity of decision')
        need(dec['spec']['targetRef']==spec['targetRef']==dict(name=name,namespace=ns)
             and spec['binding']['podUID']==uid==rec['binding_uid']==rec['pod_uid']
             and meta['uid']==rec['policy_uid'] and rec['policy_namespace']==ns and rec['policy_name']==name,
             'policy to Pod binding')
        need(status['decision']=='active' and meta['generation']==g==status['appliedPolicyGeneration']
            ==rec['applied_policy_generation']==rec['policy_generation']==rec['condition_generation']
            and rec['applied_node_name']==pilot.NODE==status['appliedNodeName'],'current generation')
        need(rec['clock']=='CLOCK_MONOTONIC_RAW' and rec['worker_boot'].strip()==boot
            and rec['queries']>rec['get_errors']>=0,'launcher clock or reads')
        p=rec['enforcement_ready_monotonic_ns']
        s=rec['checks_ns']
        t=rec['gate_released_monotonic_ns']
        need(a['raw_ns']<p==status['enforcementReadyMonotonicNs']<=t<z['raw_ns'] and
             life['started_ns']-1000<=rec['entry_ns']<=s<=t,'time endpoints')
        row=dict(concurrency=n,repetition=req['repetition'],attempt=code,uid=uid,name=name,
                 generation=g,boot_id=boot,tp_ns=p,ts_ns=s,tr_ns=t,main_ns=rec['entry_ns'],
                 created_ns=[life['created_ns']-1000,life['created_ns']+1000],
                 started_ns=[life['started_ns']-1000,life['started_ns']+1000])
        m=a3_analysis.measure(row)
        need(not m['missing'] and m['total_ns']==m['pre_ns']+m['residual_ns'],'missing or invalid component')
        rows.append(row)
        details.append(row | life | reads | dict(queries=rec['queries'],get_errors=rec['get_errors'],
            time_namespace=rec['time_namespace'],policy_uid=meta['uid'],policy_rv=rec['policy_rv'],
            decision_uid=dec['metadata']['uid'],image_id=init['imageID'],submitted_ns=data['begin_ns'],
            created_pilot_ns=data['mono_ns'],accepted_pilot_ns=bound[name]['mono_ns']))
    for k in ('cid','cgroup_id','policy_uid','decision_uid'):
        need(len({d[k] for d in details})==n,'repeated '+k)
    return dict(rows=rows,details=details,clocks=clocks)

def replay(attempt):
    req=get(attempt/'plan.json')
    need(attempt.name==req['id'] and req['phase'] in ('pilot','primary'),'attempt identity')
    need(all(req[k]==v for k,v in plan.slots()[req['slot']-1].items()),'roster mismatch')
    session=attempt.parent.parent
    meta=get(attempt/'manifest.json')
    need(digest(attempt/'raw.tar.gz')==meta['sha256'],'archive digest')
    with tempfile.TemporaryDirectory() as work:
        folder=Path(work)
        read_tar(attempt/'raw.tar.gz',folder,meta['members'])
        need(get(folder/'plan.json')==req,'request')
        if (attempt/'result.json').is_file() and get(attempt/'result.json')['status']=='excluded':return None
        return inspect(folder,req,get(session/'preflight.json'),get(session/'setup.json'))

