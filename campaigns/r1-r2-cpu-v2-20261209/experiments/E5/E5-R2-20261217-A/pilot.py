"""One private E5 slot on the pilot VM: one application in one Pod, under the frozen policy of that application (or natively, for a diagnostic run).

Order: Pod created (a `sleep` container of the application image, nothing of the application running) -> native preparation (for PostgreSQL, initdb) -> signed decision with the
frozen policy, waited for until active -> the application is started by `kubectl exec`, so every execve of the application and of its tools is judged by the policy -> the load
(from the same container, or from a second Pod without policy for Nginx) -> the product of the load is checked. The pilot records every command with its clock; the audit
judges offline."""
import contextlib,hashlib,json,os,re,signal,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
import e5apps,e5model,rcfg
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
def rows(file):
    path=out/file
    return [json.loads(x) for x in path.read_bytes().splitlines(True) if x.endswith(b'\n')] if path.exists() else []
def pod_info(label,pod_name=None):
    p=get('pod',pod_name)
    c=p['status']['containerStatuses'][0]
    info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],ip=p['status'].get('podIP'),
              running='running' in c['state'],restarts=c['restartCount'])
    put('pod-'+label+('' if not pod_name else '-load')+'.json',info)
    assert info['running'] and info['restarts']==0 and info['node']==worker
    return info
def pod_manifest(pod_name,app_key,user,seconds,mounts=True):
    uid,gid=user.split(':')
    c=dict(name='app',image=images[app_key],imagePullPolicy='Never',command=['/bin/sleep',str(seconds)],
           securityContext=dict(runAsUser=int(uid),runAsGroup=int(gid),runAsNonRoot=True,allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])))
    spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,containers=[c])
    if mounts:
        spec['volumes']=[dict(name='e5',hostPath=dict(path=str(base/'e5'),type='Directory'))]
        c['volumeMounts']=[dict(name='e5',mountPath=e5apps.DIR,readOnly=True)]
    return dict(apiVersion='v1',kind='Pod',metadata=dict(name=pod_name,namespace=ns),spec=spec)

step=[0]
def cmd(pod_name,argv,label,limit=240):
    """kubectl exec of one command to completion; the command, its clocks, its exit status and its bounded output are recorded."""
    step[0]+=1;n=step[0]
    start=mono();t0=time.time_ns()
    try:
        p=sp.run(k[:2]+['-n',ns,'exec',pod_name,'-c','app','--']+argv,capture_output=True,timeout=limit)
        rc,so,se=p.returncode,p.stdout,p.stderr
    except sp.TimeoutExpired as e:
        rc,so,se=-9,e.stdout or b'',(e.stderr or b'')+b'\n[pilot: timeout]'
    end=mono()
    put('cmd-%02d.out'%n,so[-MAXOUT:]);put('cmd-%02d.err'%n,se[-MAXOUT:])
    record('ops.jsonl',kind='cmd',n=n,label=label,pod=pod_name,argv=argv,start_mono=start,end_mono=end,start_utc=t0,rc=rc,out_bytes=len(so),err_bytes=len(se),
           out_truncated=len(so)>MAXOUT or len(se)>MAXOUT)
    return rc,so.decode('utf8','replace'),se.decode('utf8','replace'),n

def run(stack):
    app,runn=e5model.slot(pod_index)
    seconds=15 if e5model.short(pod_index) else e5apps.SECONDS
    policy_on=runn!='native'
    put('setup.json',dict(name=name,app=app,run=runn,pod=pod_index,seconds=seconds,policy=policy_on,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),utc=time.time_ns(),
                          model_digest=e5model.digest()))
    kub('create','namespace',ns)
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    fixture=pod_manifest(name,e5apps.IMAGE[app],e5apps.USER[app],rcfg.POD_SECONDS-10)
    put('fixture.json',fixture)
    load_pod=None
    if app in e5apps.LOAD_IMAGE:
        load_pod=name+'-load'
        put('fixture-load.json',pod_manifest(load_pod,e5apps.LOAD_IMAGE[app],'65532:65532',rcfg.POD_SECONDS-10))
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
    names=kub('api-resources','-oname').decode().split()
    pres=next(x for x in names if x.startswith('runtimesecuritypolicies.'))
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    first=pod_info('before')
    load_info=None
    if load_pod:
        kub('create','-f','-',body=json.dumps(json.loads((out/'fixture-load.json').read_bytes())).encode())
        kub('-n',ns,'wait','--for=condition=Ready','pod/'+load_pod,'--timeout=40s')
        load_info=pod_info('before',load_pod)
    rpc('beat',label='pods')
    # --- native preparation (before any policy)
    for argv in e5apps.prepare(app):
        rc,_,_,_=cmd(name,argv,'prepare');assert rc==0,'preparation failed'
    # --- the signed decision with the frozen policy, waited for until active
    if policy_on:
        issued=rpc('issue-batch',uid=initial['uid'],label='L0',first=1,count=1,ttl='30m',app=app)
        manifest=json.loads(issued[0]['manifest'])
        kub('create','-f','-',body=json.dumps(manifest).encode())
        kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
        d=get('aiplacementdecision');ann=d['metadata'].get('annotations',{}).get('ai.sovereign.io/placement-token','');assert ann
        d['token_sha256']=hashlib.sha256(ann.encode()).hexdigest();d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
        put('D-start.json',d)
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
    # --- the application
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
    # --- commands that are part of the workload, then the timed load
    for argv in e5apps.after_start(app):
        ok=False
        for attempt in range(5):
            rc,_,_,_=cmd(name,argv,'after_start')
            if rc==0:ok=True;break
            time.sleep(2.0)
        assert ok,'after-start command failed'
    where,argv=e5apps.load(app,runn,seconds)
    pod_for=load_pod if where=='load' else name
    if where=='load':argv=[a.replace('127.0.0.1',first['ip']) for a in argv]
    t_load=mono()
    rc,so_,se_,n=cmd(pod_for,argv,'load',limit=max(seconds+120,200))
    ok,facts=e5apps.judge(app,runn,rc,so_,se_)
    v=e5apps.verify(app)
    verify=None
    if v:
        rcv,sov,sev,nv=cmd(name,v[1],'verify');vok,vf=e5apps.judge_verify(app,rcv,sov);ok=ok and vok;verify=vf
    record('ops.jsonl',kind='task',app=app,run=runn,success=ok,facts=facts,verify=verify,load_n=n,load_start_mono=t_load,mono=mono(),utc=time.time_ns(),server_alive=(server.poll() is None) if server else None)
    rpc('beat',label='load')
    time.sleep(12.0)        # the agent signs a report every 10 s: one of them must follow the end of the load
    if policy_on:
        pcur=get(pres,check=False)
        ids=pcur['status']['appliedCgroupIDs'] if pcur else p0['status']['appliedCgroupIDs']
        rpc('maps',label='end',ids=ids)
        put('P-final.json',pcur if pcur else dict(absent=True))
        d=get('aiplacementdecision',check=False)
        if d:d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
        put('D-final.json',d if d else dict(absent=True))
    else:
        put('P-final.json',dict(absent=True,reason='native run'));put('D-final.json',dict(absent=True,reason='native run'));put('P-start.json',dict(absent=True,reason='native run'));put('D-start.json',dict(absent=True,reason='native run'))
    try:pod_info('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    if load_pod:
        try:pod_info('after',load_pod)
        except Exception:put('pod-after-load.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=True,success=ok))

if __name__=='__main__':
    name,arm,mode,trial,pod_arg=sys.argv[1:6]
    ns='run-'+name
    pod_index=int(pod_arg)
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
