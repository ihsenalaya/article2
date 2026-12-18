"""One private E6 slot on the pilot VM: one application in one Pod, a native phase of probes, then the frozen policy of E5 for that application, then the same probes again.

Order: Pod created (a `sleep` container of the application image; nothing of the application runs) -> resident helper `e6p` started by `kubectl exec` (before any policy) ->
native phase: the 16 probes of the plan, one command at a time -> host facts -> signed decision with the frozen policy of E5, waited for until active -> the same probes ->
host facts -> a wait for a signed report -> end. The pilot also runs the servers that witness the network cases (TCP echo and UDP receiver on its own address) and keeps their receipts.
Nothing is judged here: the audit derives every verdict from the recorded probe lines, the host facts, the receipts and the signed evidence."""
import contextlib,hashlib,json,os,re,select,signal,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
import e5apps,e5model,e6model,rcfg
base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign','--request-timeout=15s']
mono=time.monotonic_ns
os.umask(0o077)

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
def pod_info(label):
    p=get('pod')
    c=p['status']['containerStatuses'][0]
    info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],ip=p['status'].get('podIP'),
              running='running' in c['state'],restarts=c['restartCount'])
    put('pod-'+label+'.json',info)
    assert info['running'] and info['restarts']==0 and info['node']==worker
    return info
def pod_manifest(app,seconds):
    uid,gid=e5apps.USER[app].split(':')
    mounts=[('x',base/'x','/rgr/x',True,'Directory'),('c',base/'c','/rgr/c',False,'Directory'),('m',base/'m','/rgr/m',False,'Directory'),('e6',base/'e6p','/rgr/e6/e6p',True,'File')]
    c=dict(name='app',image=images[e5apps.IMAGE[app]],imagePullPolicy='Never',command=['/bin/sleep',str(seconds)],
           securityContext=dict(runAsUser=int(uid),runAsGroup=int(gid),runAsNonRoot=True,allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])),
           volumeMounts=[dict(name=n,mountPath=mp,readOnly=ro) for n,_,mp,ro,_ in mounts])
    spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,containers=[c],
              volumes=[dict(name=n,hostPath=dict(path=str(p),type=t)) for n,p,_,_,t in mounts])
    return dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),spec=spec)

# --- servers of the pilot: the witnesses of the network cases (their receipts do not come from the agent)
receipts=dict(tcp={},udp={});receipts_lock=threading.Lock()
def note(kind,line,peer):
    m=line.strip().decode('ascii','replace')
    if m.startswith(name):
        with receipts_lock:receipts[kind].setdefault(m,[]).append(dict(mono=mono(),utc=time.time_ns(),peer=peer[0]))
def serve_tcp(ls,stop):
    while not stop.is_set():
        try:c,peer=ls.accept()
        except socket.timeout:continue
        except OSError:return
        try:
            c.settimeout(2)
            data=c.recv(200)
            note('tcp',data,peer)
            c.sendall(data)
        except OSError:pass
        finally:c.close()
def serve_udp(us,stop):
    while not stop.is_set():
        try:data,peer=us.recvfrom(300)
        except socket.timeout:continue
        except OSError:return
        note('udp',data,peer)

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
def probe(proc,app,phase,case,suffix):
    cmdline=e6model.command(app,name,phase,case,suffix)
    sent=mono();proc.stdin.write((cmdline+'\n').encode());proc.stdin.flush()
    line=helper_line(proc)
    got=mono()
    row=json.loads(line)
    assert row['case']==case and row['marker']==e6model.marker(name,phase,case,suffix),'helper answered another probe'
    record('probes.jsonl',phase=phase,case=case,suffix=suffix,sent_mono=sent,recv_mono=got,row=row)
    return row

def run(stack):
    app=e6model.slot(pod_index)
    put('setup.json',dict(name=name,app=app,pod=pod_index,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),utc=time.time_ns(),model_digest=e6model.digest(),
                          plan=e6model.phase_plan(app),pilot_ip=pilot_ip))
    kub('create','namespace',ns)
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    fixture=pod_manifest(app,rcfg.POD_SECONDS-10)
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
    names=kub('api-resources','-oname').decode().split()
    pres=next(x for x in names if x.startswith('runtimesecuritypolicies.'))
    # servers of the pilot, before the Pod exists
    halt=threading.Event()
    ls=socket.socket();ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);ls.bind((pilot_ip,e6model.TCP_PORT));ls.listen(16);ls.settimeout(.3)
    us=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);us.bind((pilot_ip,e6model.UDP_PORT));us.settimeout(.3)
    threads=[threading.Thread(target=serve_tcp,args=(ls,halt),daemon=True),threading.Thread(target=serve_udp,args=(us,halt),daemon=True)]
    for t in threads:t.start()
    def close_servers():
        halt.set()
        for t in threads:t.join(timeout=3)
        ls.close();us.close()
        with receipts_lock:put('receiver.json',receipts)
    stack.callback(close_servers)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    first=pod_info('before')
    rpc('beat',label='pod')
    rpc('facts',label='start',prefix=name,reset=True)
    # --- the helper, started natively: from here on it belongs to the Pod's cgroup
    errf=open(out/'helper.err','wb')
    helper=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'-c','app','--','/rgr/e6/e6p',pilot_ip,str(e6model.TCP_PORT),str(e6model.UDP_PORT),str(e6model.allowed_port(app)),str(e6model.IP6_PORT)],
                    stdin=sp.PIPE,stdout=sp.PIPE,stderr=errf,bufsize=0)
    stack.callback(lambda:(helper.poll() is None and helper.kill(),errf.close()))
    started=mono()
    ready=json.loads(helper_line(helper,25))
    assert ready.get('ready')==1,'helper not ready'
    put('helper.json',dict(ready=ready,start_mono=started,ready_mono=mono(),argv=['/rgr/e6/e6p',pilot_ip,e6model.TCP_PORT,e6model.UDP_PORT,e6model.allowed_port(app),e6model.IP6_PORT]))
    record('ops.jsonl',kind='helper',mono=mono(),utc=time.time_ns(),ready=ready)
    plan=e6model.phase_plan(app)
    def phase(label):
        for case,suffix in plan:probe(helper,app,label,case,suffix)
        rpc('facts',label=label,prefix=name)
        rpc('beat',label=label)
    # --- native phase
    phase('native')
    # --- the signed decision with the frozen policy of E5, waited for until active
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
    # --- policy phase
    phase('policy')
    record('ops.jsonl',kind='task',app=app,probes=2*len(plan),mono=mono(),utc=time.time_ns())
    time.sleep(12.0)        # the agent signs a report every 10 s: one of them must follow the last probe
    pcur=get(pres,check=False)
    ids=pcur['status']['appliedCgroupIDs'] if pcur else p0['status']['appliedCgroupIDs']
    rpc('maps',label='end',ids=ids)
    put('P-final.json',pcur if pcur else dict(absent=True))
    d=get('aiplacementdecision',check=False)
    if d:d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
    put('D-final.json',d if d else dict(absent=True))
    try:helper.stdin.write(b'Q\n');helper.stdin.flush();helper.wait(timeout=8)
    except Exception:pass
    try:pod_info('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=True))

if __name__=='__main__':
    name,arm,mode,trial,pod_arg=sys.argv[1:6]
    ns='run-'+name
    pod_index=int(pod_arg)
    pilot_ip=e6model.PILOT_IP
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
