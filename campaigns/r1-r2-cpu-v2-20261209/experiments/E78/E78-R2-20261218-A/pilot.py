"""One private E78 slot on the pilot VM: one application in one Pod, under one configuration (C0 none, C1/C2 RuntimeGuard, C3 Tetragon, C4 KubeArmor).

Order: Pod created (a `sleep` container of the application image) -> resident helper `e6p` started natively -> preparation of the application (PostgreSQL: initdb) -> native probes ->
rules of the configuration created and waited for (the first forbidden probe must be refused) -> probes under the rules -> perf slot only: the application is started by `kubectl exec`
(so every execve is judged), a warm-up, the timed load between two samples of the CPU of the worker and of the Pods of the tool, the probes again.
Nothing is judged here: the audit derives every verdict from the recorded lines, the host facts and the signed evidence or the tool's own events."""
import contextlib,hashlib,json,os,re,select,signal,subprocess as sp,sys,time
from pathlib import Path
import e5apps,e5model,e6model,e78model,rcfg
base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign','--request-timeout=15s']
mono=time.monotonic_ns
os.umask(0o077)
MAXOUT=20000

def put(file,data):
    if not isinstance(data,bytes):data=json.dumps(data,indent=2).encode()+b'\n'
    (out/file).write_bytes(data)
def record(file,**data):
    with (out/file).open('a') as f:f.write(json.dumps(data,separators=(',',':'))+'\n')
def exchange(op,**params):
    print(json.dumps(dict(op=op,**params)),flush=True)
    data=json.loads(sys.stdin.readline())
    if not data['ok']:raise RuntimeError('external control '+op)
    return data['value']
rpc=exchange
def kub(*args,body=None,check=True,timeout=25):
    before=mono()
    p=sp.run(k+list(args),input=body,capture_output=True,timeout=timeout)
    record('api.jsonl',cmd=list(args[:3]),start=before,end=mono(),rc=p.returncode)
    if p.returncode and check:
        (base/(name+'.diagnostic')).write_bytes(p.stderr)
        raise RuntimeError('kubectl '+str(args[:3]))
    return p.stdout
def get(kind,pod_name=None,check=True):
    o=kub('-n',ns,'get',kind,pod_name or name,'-ojson',check=check)
    return json.loads(o) if o else None
def wait(fn,limit=20,step=0.2):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        r=fn()
        if r:return r
        time.sleep(step)
    raise RuntimeError('timeout '+fn.__name__)
def pod_info(label,pod_name=None):
    p=get('pod',pod_name)
    c=p['status']['containerStatuses'][0]
    info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],ip=p['status'].get('podIP'),
              running='running' in c['state'],restarts=c['restartCount'])
    put('pod-'+label+('' if not pod_name else '-load')+'.json',info)
    assert info['running'] and info['restarts']==0 and info['node']==worker
    return info
def pod_manifest(pod_name,app_key,user,seconds,main):
    uid,gid=user.split(':')
    mounts=[('e5',base/'e5',e5apps.DIR,True,'Directory')]
    if main:mounts+=[('x',base/'x','/rgr/x',True,'Directory'),('c',base/'c','/rgr/c',False,'Directory'),('m',base/'m','/rgr/m',False,'Directory'),('e6',base/'e6p','/rgr/e6/e6p',True,'File')]
    c=dict(name='app',image=images[app_key],imagePullPolicy='Never',command=['/bin/sleep',str(seconds)],
           securityContext=dict(runAsUser=int(uid),runAsGroup=int(gid),runAsNonRoot=True,allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])),
           volumeMounts=[dict(name=n,mountPath=mp,readOnly=ro) for n,_,mp,ro,_ in mounts])
    env=e78model.container_env(app) if main else {}
    if env:c['env']=[dict(name=a,value=b) for a,b in sorted(env.items())]
    spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,containers=[c],
              volumes=[dict(name=n,hostPath=dict(path=str(p),type=t)) for n,p,_,_,t in mounts])
    return dict(apiVersion='v1',kind='Pod',metadata=dict(name=pod_name,namespace=ns,labels={e78model.LABEL:name} if main else {}),spec=spec)

ARM_TRIES=60
# --- commands run to completion (preparation, application, load)
step=[0]
def cmd(pod_name,argv,label,limit=240,container='app'):
    step[0]+=1;n=step[0]
    start=mono();t0=time.time_ns()
    try:
        p=sp.run(k[:2]+['-n',ns,'exec',pod_name,'-c',container,'--']+argv,capture_output=True,timeout=limit)
        rc,so,se=p.returncode,p.stdout,p.stderr
    except sp.TimeoutExpired as e:
        rc,so,se=-9,e.stdout or b'',(e.stderr or b'')+b'\n[pilot: timeout]'
    end=mono()
    put('cmd-%02d.out'%n,so[-MAXOUT:]);put('cmd-%02d.err'%n,se[-MAXOUT:])
    record('ops.jsonl',kind='cmd',n=n,label=label,pod=pod_name,argv=argv,start_mono=start,end_mono=end,start_utc=t0,rc=rc,out_bytes=len(so),err_bytes=len(se),out_truncated=len(so)>MAXOUT or len(se)>MAXOUT)
    return dict(rc=rc,out=so.decode('utf8','replace'),err=se.decode('utf8','replace'),wall_s=(end-start)/1e9,n=n)

# --- the resident helper
def helper_line(proc,limit=12):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        r,_,_=select.select([proc.stdout],[],[],0.4)
        if r:
            line=proc.stdout.readline()
            if not line:raise RuntimeError('helper closed its output')
            return line
        if proc.poll() is not None:raise RuntimeError('helper exited')
    raise RuntimeError('helper timeout')
def probe(proc,phase,case,suffix):
    cmdline=e78model.command(app,name,phase,case,suffix)
    sent=mono();proc.stdin.write((cmdline+'\n').encode());proc.stdin.flush()
    line=helper_line(proc)
    got=mono()
    row=json.loads(line)
    assert row['case']==case and row['marker']==e78model.marker(name,phase,case,suffix),'helper answered another probe'
    record('probes.jsonl',phase=phase,case=case,suffix=suffix,sent_mono=sent,recv_mono=got,row=row)
    return row

# --- the cost of the tool
def tool_uids():
    items=json.loads(kub('get','pods','-A','--field-selector','spec.nodeName='+worker,'-ojson'))['items']
    return [p['metadata']['uid'] for p in items if e78model.is_tool_pod(config,p['metadata']['namespace'],p['metadata']['name'])]
def sample(label,uids):
    v=rpc('cpu',label=label,uids=uids)
    record('ops.jsonl',kind='sample',label=label,mono=mono(),utc=time.time_ns())
    return v

def create_rules(pod_uid,stack):
    """The rules of the configuration, created while the Pod runs. Returns what the audit needs to find them again."""
    if config in e78model.RG_CONFIGS:
        issued=rpc('issue-batch',uid=pod_uid,label='L0',first=1,count=1,ttl='30m',app=app,config=config)
        manifest=json.loads(issued[0]['manifest'])
        kub('create','-f','-',body=json.dumps(manifest).encode())
        kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
        d=get('aiplacementdecision');ann=d['metadata'].get('annotations',{}).get('ai.sovereign.io/placement-token','');assert ann
        d['token_sha256']=hashlib.sha256(ann.encode()).hexdigest();d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
        put('D-start.json',d)
        names=kub('api-resources','-oname').decode().split()
        pres=next(x for x in names if x.startswith('runtimesecuritypolicies.'))
        def active():
            p=get(pres,check=False)
            if not p:return None
            s=p.get('status',{})
            cond=next((c['status'] for c in s.get('conditions',[]) if c['type']=='EnforcementReady' and c.get('observedGeneration')==p['metadata']['generation']),None)
            return p if (cond=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified' and s.get('appliedPolicyGeneration')==p['metadata']['generation']) else None
        p0=wait(active,rcfg.CONFIRM_SECONDS,0.25)
        put('P-start.json',p0)
        ids=p0['status']['appliedCgroupIDs'];assert ids and all(i.isdigit() for i in ids)
        rpc('maps',label='start',ids=ids)
        record('ops.jsonl',kind='policy_active',generation=p0['metadata']['generation'],mono=mono(),utc=time.time_ns(),cgroups=ids)
        return dict(pres=pres,ids=ids)
    if config=='C3':
        pol=e78model.tetragon_policy(name,ns,app);put('tool-policy.json',pol)
        kub('create','-f','-',body=json.dumps(pol).encode())
    elif config=='C4':
        pols=e78model.kubearmor_policies(name,ns,app);put('tool-policy.json',pols)
        for p in pols:kub('create','-f','-',body=json.dumps(p).encode())
    record('ops.jsonl',kind='rules_created',config=config,mono=mono(),utc=time.time_ns())
    return dict()

def run(stack):
    kind_plan=e78model.plan(kind)
    put('setup.json',dict(name=name,app=app,config=config,kind=kind,pod=pod_index,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),utc=time.time_ns(),
                          model_digest=e78model.digest(),plan=kind_plan))
    kub('create','namespace',ns)
    if config=='C4':
        kub('annotate','namespace',ns,*[a+'='+b for a,b in sorted(e78model.KA_NS_ANNOTATIONS.items())])
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    fixture=pod_manifest(name,e5apps.IMAGE[app],e5apps.USER[app],rcfg.POD_SECONDS-10,True)
    put('fixture.json',fixture)
    load_pod=None
    if kind=='perf' and e78model.uses_load_pod(app):
        load_pod=name+'-load'
        put('fixture-load.json',pod_manifest(load_pod,e5apps.LOAD_IMAGE[app],'65532:65532',rcfg.POD_SECONDS-10,False))
    if config in e78model.RG_CONFIGS:
        ctx=kub('config','current-context').decode().strip()
        path=out/'evidence.jsonl'
        collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,'--namespace','aiops-system','--resource','evidence','--name',name,
            '--duration','%ds'%(rcfg.POD_SECONDS-15),'--out',path],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop(p=collector):
            if p.poll() is None:p.send_signal(signal.SIGTERM)
            try:p.wait(timeout=5)
            except sp.TimeoutExpired:p.kill();p.wait(timeout=5)
        stack.callback(stop)
        wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    first=pod_info('before')
    if load_pod:
        kub('create','-f','-',body=json.dumps(json.loads((out/'fixture-load.json').read_bytes())).encode())
        kub('-n',ns,'wait','--for=condition=Ready','pod/'+load_pod,'--timeout=40s')
        pod_info('before',load_pod)
    uids=tool_uids()+[first['uid']]
    put('tool-pods.json',dict(config=config,uids=uids))
    rpc('beat',label='pods')
    rpc('bpf',label='start')
    rpc('facts',label='start',prefix=name,reset=True)
    # --- the helper, started natively: from here on it belongs to the Pod's cgroup
    errf=open(out/'helper.err','wb')
    helper=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'-c','app','--','/rgr/e6/e6p',e6model.PILOT_IP,str(e6model.TCP_PORT),str(e6model.UDP_PORT),'0',str(e6model.IP6_PORT)],
                    stdin=sp.PIPE,stdout=sp.PIPE,stderr=errf,bufsize=0)
    stack.callback(lambda:(helper.poll() is None and helper.kill(),errf.close()))
    started=mono()
    ready=json.loads(helper_line(helper,25))
    assert ready.get('ready')==1,'helper not ready'
    put('helper.json',dict(ready=ready,start_mono=started,ready_mono=mono()))
    record('ops.jsonl',kind='helper',mono=mono(),utc=time.time_ns(),ready=ready)
    # --- native preparation of the application (before any rule)
    if kind=='perf':
        for argv in e5apps.prepare(app):
            r=cmd(name,argv,'prepare');assert r['rc']==0,'preparation failed'
    def phase(label,plan_):
        for case,suffix in plan_:probe(helper,label,case,suffix)
        rpc('facts',label=label,prefix=name)
        rpc('beat',label=label)
    phase('native',kind_plan)
    # --- the rules of the configuration
    t_rules=mono()
    created=create_rules(initial['uid'],stack)
    # arming: the rules of the peer tools are created asynchronously; the first forbidden program must be refused before the policy phase starts (C0: nothing to wait for)
    armed=None
    if config!='C0':
        done={'X1':False,'F1':False};tries=0
        for i in range(1,ARM_TRIES+1):
            for case in ('X1','F1'):
                if done[case]:continue
                row=probe(helper,'arm',case,'w%02d'%i);tries+=1
                if row['v']=='D':done[case]=True
            if all(done.values()):armed=tries;break
            time.sleep(0.5)
        assert armed,'rules not effective: the first forbidden program and the credential file were not both refused (%d arming rounds)'%ARM_TRIES
    record('ops.jsonl',kind='armed',config=config,attempts=armed,seconds=(mono()-t_rules)/1e9,mono=mono(),utc=time.time_ns())
    phase('policy',kind_plan)
    task=None
    if kind=='perf':
        # --- the application, started under the rules
        server=None
        srv=e5apps.start(app)
        if srv:
            step[0]+=1;n=step[0]
            so=open(out/('cmd-%02d.out'%n),'wb');se=open(out/('cmd-%02d.err'%n),'wb')
            t=mono()
            server=sp.Popen(k[:2]+['-n',ns,'exec',name,'-c','app','--']+srv,stdout=so,stderr=se,stdin=sp.DEVNULL)
            record('ops.jsonl',kind='server',n=n,label='start',pod=name,argv=srv,start_mono=t,start_utc=time.time_ns())
            def close_server():
                if server.poll() is None:server.terminate()
                try:server.wait(timeout=5)
                except sp.TimeoutExpired:server.kill()
                so.close();se.close()
                record('ops.jsonl',kind='server_end',n=n,rc=server.returncode,mono=mono())
            stack.callback(close_server)
            time.sleep(6.0)
            assert server.poll() is None,'server exited'
        rpc('beat',label='server')
        for argv in e5apps.after_start(app):
            ok=False
            for attempt in range(5):
                r=cmd(name,argv,'after_start')
                if r['rc']==0:ok=True;break
                time.sleep(2.0)
            assert ok,'after-start command failed'
        def where(container):
            return (load_pod,'app') if container=='load' else (name,'app')
        def fix(argv):return [a.replace('127.0.0.1',first['ip']) for a in argv] if load_pod else argv
        for container,argv in e78model.warm(app):
            pod_for,c=where(container)
            r=cmd(pod_for,fix(argv) if container=='load' else argv,'warm',limit=120,container=c)
            assert r['rc']==0,'warm-up failed'
        rpc('beat',label='warm')
        runs={}
        sampled=False
        for label,container,argv in e78model.measure(app):
            if label in ('load','build-1') and not sampled:
                sample('load-start',uids);sampled=True
            pod_for,c=where(container)
            r=cmd(pod_for,fix(argv) if container=='load' else argv,label,limit=max(e78model.MEASURE_S+120,200),container=c)
            runs[label]=r
            if r['rc']!=0 and label.startswith(('build','clean')):break
            if label=='build-%d'%(e78model.BUILDS-1) or label=='load':sample('load-end',uids)
        ok,metrics,facts=e78model.parse(app,runs)
        task=dict(success=ok,metrics=metrics,facts=facts)
        record('ops.jsonl',kind='task',app=app,config=config,success=ok,metrics=metrics,facts=facts,mono=mono(),utc=time.time_ns())
        rpc('beat',label='load')
        phase('after',kind_plan)
    # --- evidence of the tool
    if config in e78model.RG_CONFIGS:
        time.sleep(12.0)        # the agent signs a report every 10 s: one of them must follow the last probe
        pcur=get(created['pres'],check=False)
        ids=pcur['status']['appliedCgroupIDs'] if pcur else created['ids']
        rpc('maps',label='end',ids=ids)
        put('P-final.json',pcur if pcur else dict(absent=True))
        d=get('aiplacementdecision',check=False)
        if d:d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
        put('D-final.json',d if d else dict(absent=True))
    else:
        time.sleep(3.0)
        if config=='C3':
            pods=[p for p in json.loads(kub('-n','kube-system','get','pods','-ojson'))['items'] if p['spec'].get('nodeName')==worker and p['metadata']['name'].startswith('runtimeguard-r1r2-tetragon-') and 'rthooks' not in p['metadata']['name'] and 'operator' not in p['metadata']['name']]
            agent=pods[0]['metadata']['name']
            stats=kub('-n','kube-system','exec',agent,'-c','tetragon','--','tetra','tracingpolicy','list','-o','json',timeout=40)
            put('tool-stats.json',stats)
            logs=kub('-n','kube-system','logs',agent,'-c','export-stdout','--since=600s',timeout=60)
            lines=[l for l in logs.splitlines() if name.encode() in l]
            put('tool-events.jsonl',b'\n'.join(lines)+(b'\n' if lines else b''))
        elif config=='C4':
            relay=kub('-n','kubearmor','logs','deployment/kubearmor-relay','--since=600s',timeout=60)
            lines=[l for l in relay.splitlines() if name.encode() in l]
            put('tool-events.jsonl',b'\n'.join(lines)+(b'\n' if lines else b''))
    rpc('cpu',label='end',uids=uids)
    rpc('bpf',label='end')
    try:helper.stdin.write(b'Q\n');helper.stdin.flush();helper.wait(timeout=8)
    except Exception:pass
    try:pod_info('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    if load_pod:
        try:pod_info('after',load_pod)
        except Exception:put('pod-after-load.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=True,success=(task or {}).get('success')))

if __name__=='__main__':
    name,arm,config,trial,pod_arg,app,kind=sys.argv[1:8]
    assert config in e78model.CONFIGS and app in e78model.APPS and kind in e78model.KIND
    ns='run-'+name
    pod_index=int(pod_arg)
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
