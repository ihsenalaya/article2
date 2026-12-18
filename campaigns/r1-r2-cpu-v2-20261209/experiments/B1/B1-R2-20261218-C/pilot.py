"""One private B1 slot on the pilot VM: one Pod, one load of file opens, three signed reports.

Order: Pod created (a `sleep` container) -> signed decision and policy (agent flags of the slot's mode) active -> first signed report after the activation (the `before` window) -> optional single
forbidden open (mixed case) -> node counters -> the generator (`rategen`) opens the target for LOAD_S seconds -> node counters -> second signed report (the `during` window) -> third signed report (the
`after` window). Every report is archived and appraised by the external verifier (verify-evidence) on this VM. Nothing is judged here: the audit derives every verdict from the recorded files."""
import contextlib,hashlib,json,os,re,select,signal,subprocess as sp,sys,time
from pathlib import Path
import b1model,e5model,rcfg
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
def pod_manifest(pod_name,seconds,plan):
    mounts=[('b1',base/'b1','/rgr/b1',True,'Directory'),('c',base/'c','/rgr/c',True,'Directory')]
    if plan['device']=='wrapper':mounts.append(('g',base/'g','/rgr/g',False,'Directory'))
    if plan['device']=='wrapper':
        command=['/bin/sh','-c',b1model.WRAPPER,b1model.GENERATOR,b1model.gate_path(pod_name),plan['target'] or '-',str(plan['rate']),str(plan['load_s']),str(plan['procs'])]
    else:
        command=[b1model.SLEEP,str(seconds)]
    c=dict(name='app',image=images[b1model.IMAGE],imagePullPolicy='Never',command=command,
           securityContext=dict(runAsUser=65532,runAsGroup=65532,runAsNonRoot=True,allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])),
           volumeMounts=[dict(name=n,mountPath=mp,readOnly=ro) for n,_,mp,ro,_ in mounts])
    spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,containers=[c],
              volumes=[dict(name=n,hostPath=dict(path=str(p),type=t)) for n,p,_,_,t in mounts])
    return dict(apiVersion='v1',kind='Pod',metadata=dict(name=pod_name,namespace=ns),spec=spec)

step=[0]
def cmd(pod_name,argv,label,limit=120,container='app'):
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

def activate(pod_uid):
    """The signed decision of the slot and the wait for the active policy. Same chain as E5 to E78: the policy is the one of the agent flags of the decision."""
    issued=rpc('issue-batch',uid=pod_uid,label='L0',first=1,count=1,ttl='30m',app=b1model.APP,config=config,mode=mode)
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

# --- the signed reports
def report():
    o=kub('-n','aiops-system','get','runtimeplacementevidence',name,'-ojson',check=False)
    return json.loads(o) if o else None
def next_report(label,after,limit=50):
    """The first signed report whose sequence is above `after` (the agent emits one every evidence interval). Archived and appraised at once."""
    t0=mono()
    def newer():
        r=report()
        return r if r and int(r.get('status',{}).get('evidenceSequence',0))>after else None
    r=wait(newer,limit,0.5)
    t1=mono()
    put('T-%s.json'%label,r)
    pol=get(created['pres'],check=False)
    ap=sp.run(['python3','-B',str(base/'isolated.py')],input=json.dumps([r,pol]).encode(),capture_output=True,timeout=60)
    put('V-%s.json'%label,ap.stdout if ap.returncode==0 and ap.stdout.strip() else dict(rc=ap.returncode,stderr=ap.stderr.decode('utf8','replace')[-2000:]))
    record('ops.jsonl',kind='report',label=label,sequence=int(r['status']['evidenceSequence']),wait_start=t0,seen_mono=t1,seen_utc=time.time_ns(),appraised=ap.returncode==0)
    rpc('beat',label='r-'+label)
    return r

def run(stack):
    global created
    plan=b1model.slot_plan(kind,condition,rate)
    assert plan['procs']==procs and plan['rate']==rate,'plan and arguments differ'
    put('setup.json',dict(name=name,config=config,kind=kind,condition=condition,rate=rate,mode=mode,pod=pod_index,procs=procs,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),
                          utc=time.time_ns(),model_digest=b1model.digest(),plan=plan))
    kub('create','namespace',ns)
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    fixture=pod_manifest(name,rcfg.POD_SECONDS-10,plan)
    put('fixture.json',fixture)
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
    rpc('beat',label='pod')
    rpc('bpf',label='start')
    created=activate(initial['uid'])
    traced=kind=='attribution'
    rpc('counters',label='idle')
    if traced:
        seq0=0                                  # attribution: no `before` window, the gate opens right after the activation as in the initial device
    else:
        r0=next_report('before',0)              # first report after the activation: the window without load
        seq0=int(r0['status']['evidenceSequence'])
    # --- the load starts right after a report so that it lies inside the next cycle
    if traced:rpc('trace',label='trace',action='start',uid=initial['uid'])
    rpc('counters',label='start')               # the counters and the CPU sample come first: the forbidden open of the mixed case is inside the counted interval
    rpc('cpu',label='load-start',uids=[],agent=True)
    if kind=='mixed':
        v=cmd(name,[b1model.GENERATOR,b1model.FILE_DENY[0],'1','1','1'],'violation',limit=30)
        record('ops.jsonl',kind='violation',rc=v['rc'],mono=mono(),utc=time.time_ns())
    if traced:rpc('trace',label='trace',action='mark',name='trigger')
    t_load=mono()
    lg=''
    if plan['device']=='plain':
        r=cmd(name,[b1model.GENERATOR,plan['target'],str(rate),str(b1model.LOAD_S),str(procs)],'load',limit=b1model.LOAD_S+60)
    else:
        if plan['trigger']=='exec':
            t=cmd(name,[b1model.TOUCH,b1model.gate_path(name)],'trigger',limit=30)
            assert t['rc']==0,'trigger failed'
        else:
            g=rpc('gate',label='gate',action='create',name=name)
            record('ops.jsonl',kind='gate',created=g,mono=mono(),utc=time.time_ns())
        end=time.monotonic()+b1model.LOAD_S+25
        while time.monotonic()<end:
            lg=kub('-n',ns,'logs',name,'-c','app',check=False).decode('utf8','replace')
            if b1model.parse_rategen(lg):break
            time.sleep(1.0)
        put('cmd-load.out',lg.encode())
        r=dict(rc=0 if b1model.parse_rategen(lg) else 1,out=lg,err='',wall_s=0)
        record('ops.jsonl',kind='cmd',n=0,label='load',pod=name,argv=['(container command)'],start_mono=t_load,end_mono=mono(),start_utc=0,rc=r['rc'],out_bytes=len(lg),err_bytes=0,out_truncated=False)
    if traced:rpc('trace',label='trace',action='mark',name='end-load')
    rpc('counters',label='end')
    rpc('cpu',label='load-end',uids=[],agent=True)
    time.sleep(1.0)
    rpc('counters',label='settled')
    record('ops.jsonl',kind='load',rate=rate,procs=procs,trigger=plan['trigger'],device=plan['device'],start_mono=t_load,end_mono=mono(),utc=time.time_ns(),rc=r['rc'])
    r1=next_report('during',seq0)
    r2=next_report('after',int(r1['status']['evidenceSequence']))
    if traced:rpc('trace',label='trace',action='stop')
    if plan['device']=='wrapper':rpc('gate',label='gate-end',action='remove',name=name)
    # --- end of the slot
    pcur=get(created['pres'],check=False)
    ids=pcur['status']['appliedCgroupIDs'] if pcur else created['ids']
    rpc('maps',label='end',ids=ids)
    put('P-final.json',pcur if pcur else dict(absent=True))
    d=get('aiplacementdecision',check=False)
    if d:d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
    put('D-final.json',d if d else dict(absent=True))
    rpc('bpf',label='end')
    try:pod_info('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=True,success=r['rc']==0))

if __name__=='__main__':
    name,arm,config,trial,pod_arg,app_arg,kind=sys.argv[1:8]
    condition,rate_arg,mode,procs_arg=sys.argv[8:12]
    assert config in b1model.CONFIGS and kind in b1model.KIND and mode in b1model.MODES
    rate=int(rate_arg);procs=int(procs_arg)
    ns='run-'+name
    pod_index=int(pod_arg)
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    created=None
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
