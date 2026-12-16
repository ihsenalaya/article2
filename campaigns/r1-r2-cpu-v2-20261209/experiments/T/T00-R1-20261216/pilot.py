"""One private pilot trial. Orchestrator sends a signed fixture on stdin, never an issuer key."""
import base64,contextlib,hashlib,json,os,signal,socket,subprocess as sp,sys,tempfile,threading,time
from pathlib import Path
import probe_private_clocks as clocks
from appraise_evidence import verify

base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
host='10.44.1.20'
pilot=clocks.PILOT
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign','--request-timeout=12s']
mono=time.monotonic_ns
os.umask(0o077)

def put(file,data):
    if not isinstance(data,bytes):
        data=json.dumps(data,indent=2).encode()+b'\n'
    (out/file).write_bytes(data)

def record(file,**data):
    with (out/file).open('a') as f:
        f.write(json.dumps(data,separators=(',',':'))+'\n')

dense=threading.Event()
def rpc(op,**params):
    if op=='maps':dense.set()
    try:
        return exchange(op,**params)
    finally:
        if op=='maps':dense.clear()

def exchange(op,**params):
    print(json.dumps(dict(op=op,**params)),flush=True)
    data=json.loads(sys.stdin.readline())
    if not data['ok']:
        raise RuntimeError('external control '+op)
    return data['value']

def kub(*args,body=None):
    before=mono()
    p=sp.run(k+list(args),input=body,capture_output=True,timeout=18)
    record('api.jsonl',cmd=args[:3],start=before,end=mono(),rc=p.returncode)
    if p.returncode:
        # Never copy admission diagnostics containing a signed token to the public journal.
        (base/(name+'.diagnostic')).write_bytes(p.stderr)
        raise RuntimeError('kubectl '+str(args[:3]))
    return p.stdout

def get(kind):
    return json.loads(kub('-n',ns,'get',kind,name,'-ojson'))

def decision(label):
    d=get('aiplacementdecision')
    annotation=d['metadata'].get('annotations',{}).get('ai.sovereign.io/placement-token','')
    assert annotation
    d['token_sha256']=hashlib.sha256(annotation.encode()).hexdigest()
    d['metadata'].pop('annotations',None)
    d['metadata'].pop('managedFields',None)
    put('D-'+label+'.json',d)
    return d

def pod(label):
    p=get('pod')
    c=p['status']['containerStatuses'][0]
    info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],
              running='running' in c['state'],restarts=c['restartCount'])
    put('pod-'+label+'.json',info)
    assert info['running'] and info['restarts']==0 and info['node']==worker and info['image']==images['busybox']
    return info

def serve(listener):
    while not stopped.is_set():
        try:
            c,_=listener.accept()
        except TimeoutError:
            continue
        with c:
            c.settimeout(2)
            line=c.makefile('rb').readline(100)
            if line.startswith((name+'-').encode()):
                record('receiver.jsonl',mono=mono(),utc=time.time_ns(),marker=line.decode().strip())
                c.sendall(line)

def sync(port,nonce):
    # Same TQ1 four timestamps at a denser cadence around the intervention.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((pilot,0));sock.connect((host,port));sock.settimeout(0.18)
        index=0
        with (out/'anchors.jsonl').open('x') as f:
            while not stopped.is_set():
                request=json.dumps(dict(request_id=index,nonce=nonce)).encode()
                t1=clocks.read_clock()
                sock.send(request)
                try:
                    raw=sock.recv(1024)
                    t4=clocks.read_clock()
                    r=json.loads(raw)
                    assert r['nonce']==nonce and r['request_id']==index
                    row=dict(status='observed',sample=index,t1=t1,t2=r['t2'],t3=r['t3'],t4=t4)
                except (TimeoutError,ConnectionRefusedError):
                    row=dict(status='timeout',sample=index,t1=t1)
                f.write(json.dumps(row,separators=(',',':'))+'\n')
                if index%20==0:f.flush()
                index+=1
                stopped.wait(0.002 if dense.is_set() else 0.012)

def wait(fn,limit=20):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        result=fn()
        if result:return result
        time.sleep(0.12)
    raise RuntimeError('timeout '+fn.__name__)

def rows(file):
    path=out/file
    return [json.loads(x) for x in path.read_bytes().splitlines(True) if x.endswith(b'\n')] if path.exists() else []

def objects(kind):
    return [x['object'] for x in rows(kind+'.jsonl') if 'object' in x]

def ready(p):
    return next((x['status'] for x in p.get('status',{}).get('conditions',[]) if x['type']=='EnforcementReady'
                 and x.get('observedGeneration')==p['metadata']['generation']),None)

def current():
    p=objects('policy')
    return p[-1] if p else {}

def signed(generation,after=0):
    return [o for o in objects('evidence') if o.get('status',{}).get('signature',{}).get('signature')
            and o['status'].get('policyGeneration')==generation and o['status'].get('evidenceSequence',0)>after]

def appraise(obj,p,label):
    received=time.time_ns()
    msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],
                        input=json.dumps([obj,p]).encode(),timeout=8)
    report=json.loads(msg)
    record('verdicts.jsonl',received_utc_ns=received,label=label,seq=obj['status']['evidenceSequence'],rv=obj['metadata']['resourceVersion'],
           policy_rv=p['metadata']['resourceVersion'],**report)
    return report['verdict']

def run(stack):
    receiver=stack.enter_context(socket.socket())
    receiver.bind((pilot,0));receiver.listen(8);receiver.settimeout(.3)
    port=receiver.getsockname()[1]
    portinfo=rpc('clock')
    threads=[threading.Thread(target=serve,args=(receiver,),daemon=True),
             threading.Thread(target=sync,args=(portinfo['port'],portinfo['nonce']),daemon=True)]
    for thread in threads:thread.start()
    def close():
        stopped.set()
        for thread in threads:thread.join(3)
    stack.callback(close)
    put('setup.json',dict(port=port,name=name,case=case,field=field,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         worker_boot=portinfo['boot'],start=mono(),utc=time.time_ns()))
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=165,
        volumes=[dict(name='client',hostPath=dict(path=str(base/'client'),type='File'))],
        containers=[dict(name='fixture',image=images['busybox'],imagePullPolicy='Never',
            command=['/bin/sleep','155'],volumeMounts=[dict(name='client',mountPath='/rgp-client',readOnly=True)])]))
    kub('create','-f','-',body=json.dumps(fixture).encode())
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=30s')
    initial=pod('before')
    proc=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'--','/rgp-client',pilot+':'+str(port)],
                  stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
    def finish_client():
        proc.stdin.close()
        try:proc.wait(timeout=3)
        except sp.TimeoutExpired:proc.terminate()
    stack.callback(finish_client)
    def action(label):
        start=mono()
        if label!='ready':
            proc.stdin.write((name+'-'+label+'\n').encode());proc.stdin.flush()
        line=proc.stdout.readline()
        if not line:
            (base/(name+'.exec-error')).write_bytes(proc.stderr.read(700))
            raise RuntimeError('no client reply')
        row=json.loads(line)
        record('client.jsonl',label=label,pilot_start=start,pilot_end=mono(),**row)
        return row
    assert action('ready')['ready']
    rpc('control',port=port,label='control-before')
    ctx=kub('config','current-context').decode().strip()
    for resource,namespace in [('policy',ns),('evidence','aiops-system')]:
        path=out/(resource+'.jsonl')
        collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,
            '--namespace',namespace,'--resource',resource,'--name',name,'--duration','115s','--out',path],
            stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop(p=collector):
            if p.poll() is None:p.send_signal(signal.SIGTERM)
            p.wait(timeout=5)
        stack.callback(stop)
        wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    raw=rpc('issue',uid=initial['uid'],port=port)
    kub('create','-f','-',body=base64.b64decode(raw))
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
    d=decision('before')
    def approved():
        p=current();s=p.get('status',{})
        return p if ready(p)=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified' and s.get('appliedPolicyGeneration')==p['metadata']['generation'] else None
    p=wait(approved)
    put('P-before.json',p)
    assert p['spec']['binding']['podUID']==initial['uid'] and p['status']['evidenceMode']=='real'
    assert p['spec']['enforcementMode']=='enforce' and p['spec']['networkEgress']['allowedPorts']==[port]
    ids=p['status']['appliedCgroupIDs'];gen=p['metadata']['generation']
    assert ids and all(i.isdigit() for i in ids)
    rpc('maps',label='before',ids=ids,port=port)
    assert action('before')['ok']
    def confirmed():
        for o in reversed(signed(gen)):
            if o['status'].get('behavior',{}).get('connectAllowed',0)>0:return o
    valid=wait(confirmed)
    baseline=appraise(valid,p,'before')
    assert baseline['valid'] and baseline['authorized_and_compliant']
    assert any(r['marker']==name+'-before' for r in rows('receiver.jsonl'))
    put('T-before.json',valid)
    # T is an attribution test. Never change D, policy or local rights.
    import copy
    candidate=copy.deepcopy(valid)
    start=mono()
    accepted=True
    if case in ('other','retired'):
        candidate['status']['signature']['signature']=rpc('alternate',report=valid)
    elif case=='counter':
        original=valid['status']['behavior']['connectAllowed']
        patch=[dict(op='test',path='/metadata/resourceVersion',value=valid['metadata']['resourceVersion']),
               dict(op='replace',path='/status/behavior/connectAllowed',value=original+1)]
        put('patch.json',patch)
        target=['-n','aiops-system']
        args=target+['patch','runtimeplacementevidence',name,'--subresource=status','--type=json','-p',json.dumps(patch),'-ojson']
        before=mono()
        result=sp.run(k+args,capture_output=True,timeout=18)
        record('api.jsonl',cmd=args[:3],start=before,end=mono(),rc=result.returncode)
        put('response.json',dict(rc=result.returncode,stdout=result.stdout.decode(),stderr=result.stderr.decode()))
        accepted=False
        if result.returncode==0:
            saved=json.loads(result.stdout)
            retrieved=json.loads(kub(*target,'get','runtimeplacementevidence',name,'-ojson'))
            put('retrieved.json',retrieved)
            if saved['metadata']['resourceVersion']==retrieved['metadata']['resourceVersion']:
                candidate=retrieved
                accepted=True
    else:raise ValueError(case)
    put('mutation.json',dict(case=case,start=start,end=mono(),presented=accepted))
    if accepted:
        put('T-after.json',candidate)
        appraise(candidate,p,'after')
    put('P-after.json',get('runtimesecuritypolicy'))
    decision('after')
    rpc('maps',label='after',ids=ids,port=port)
    assert action('after')['ok']
    rpc('control',port=port,label='control-after')
    wait(lambda:any(r['marker']==name+'-after' for r in rows('receiver.jsonl')),3)
    assert initial==pod('after')
    logs=kub('-n','runtime-guard-agent-system','logs','daemonset/runtime-guard-agent-a','--since=150s')
    put('agent.log',b''.join(line for line in logs.splitlines(True) if name.encode() in line))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=all(t.is_alive() for t in threads)))

if __name__=='__main__':
    name,case,field=sys.argv[1:]
    ns='run-'+name
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
