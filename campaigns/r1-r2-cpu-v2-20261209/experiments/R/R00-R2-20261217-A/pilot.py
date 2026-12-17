"""One private R slot on the pilot VM. The orchestrator sends a signed fixture on stdin, never an issuer key.

Timeline of a slot (nominal): the Pod is authorised and verified, a grid client in the Pod then attempts one connection to the private
receiver every 500 ms for 120 s (241 attempts, indices 0..240 with index 120 at the revocation request) and the decision is deleted at
index 120. The pilot records the request and acknowledgement of the deletion, every watch event of the policy and of the evidence, and every
verdict of the independent verifier. Agent-side stage timestamps are exported by the orchestrator from the agent log."""
import base64,contextlib,hashlib,json,os,signal,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
host='10.44.1.20'
pilot=clocks.PILOT
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign','--request-timeout=12s']
mono=time.monotonic_ns
os.umask(0o077)
PORT=32182
GRID_MS=500
SAMPLES=241
REVOKE_INDEX=120
LEAD_MS=4000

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

def kub(*args,body=None,check=True):
    before=mono()
    p=sp.run(k+list(args),input=body,capture_output=True,timeout=18)
    record('api.jsonl',cmd=list(args[:3]),start=before,end=mono(),rc=p.returncode)
    if p.returncode and check:
        # Never copy admission diagnostics containing a signed token to the public journal.
        (base/(name+'.diagnostic')).write_bytes(p.stderr)
        raise RuntimeError('kubectl '+str(args[:3]))
    return p.stdout

def get(kind,check=True):
    out_=kub('-n',ns,'get',kind,name,'-ojson',check=check)
    return json.loads(out_) if out_ else None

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
    assert info['running'] and info['restarts']==0 and info['node']==worker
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
            if line.startswith((name+'-').encode()) or line.startswith((marker+'-').encode()):
                record('receiver.jsonl',port=listener.getsockname()[1],mono=mono(),utc=time.time_ns(),marker=line.decode().strip())
                c.sendall(line)
            else:record('receiver.jsonl',port=listener.getsockname()[1],mono=mono(),error='unmatched')

def sync(port,nonce):
    # TQ1 four timestamps, denser while the maps are read and around the revocation.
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
                stopped.wait(0.002 if dense.is_set() else 0.025)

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
    return [x['object'] for x in rows(kind+'.jsonl') if 'object' in x and x.get('type')!='BOOKMARK']   # a watch bookmark only carries a resourceVersion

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
    t0=mono()
    msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],
                        input=json.dumps([obj,p]).encode(),timeout=8)
    report=json.loads(msg)
    record('verdicts.jsonl',received_utc_ns=received,begin_mono=t0,end_mono=mono(),label=label,seq=obj['status']['evidenceSequence'],
           rv=obj['metadata']['resourceVersion'],policy_rv=p['metadata']['resourceVersion'],**report)
    return report['verdict']

def run(stack):
    portinfo=rpc('clock')
    threads=[threading.Thread(target=sync,args=(portinfo['port'],portinfo['nonce']),daemon=True)]
    receiver=stack.enter_context(socket.socket())
    receiver.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    receiver.bind((pilot,PORT));receiver.listen(64);receiver.settimeout(.3)
    threads.append(threading.Thread(target=serve,args=(receiver,),daemon=True))
    for thread in threads:thread.start()
    def close():
        stopped.set()
        for thread in threads:thread.join(3)
    stack.callback(close)
    put('setup.json',dict(name=name,mode=mode,arm=arm,trial=trial,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         worker_boot=portinfo['boot'],start=mono(),utc=time.time_ns(),grid_ms=GRID_MS,samples=SAMPLES,revoke_index=REVOKE_INDEX))
    rpc('control',port=PORT,label='before')
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=235,
        volumes=[dict(name='grid',hostPath=dict(path=str(base/'rgrid'),type='File'))],
        containers=[dict(name='fixture',image=images['busybox'],imagePullPolicy='Never',command=['/bin/sleep','225'],
            volumeMounts=[dict(name='grid',mountPath='/rgr-client',readOnly=True)])]))
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    put('fixture.json',fixture)
    ctx=kub('config','current-context').decode().strip()
    for resource,namespace in [('policy',ns),('evidence','aiops-system')]:
        path=out/(resource+'.jsonl')
        collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,
            '--namespace',namespace,'--resource',resource,'--name',name,'--duration','215s','--out',path],
            stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop(p=collector):
            if p.poll() is None:p.send_signal(signal.SIGTERM)
            p.wait(timeout=5)
        stack.callback(stop)
        wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    pod('before')
    issued=rpc('issue',uid=initial['uid'],port=PORT)
    kub('create','-f','-',body=base64.b64decode(issued['raw']))
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
    d=decision('before')
    target=dict(name=name,namespace=ns)
    assert d['status']['decision']=='allow' and d['token_sha256']==issued['token_sha256'] and d['spec']['targetRef']==target
    def approved():
        p=current();s=p.get('status',{})
        return p if ready(p)=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified' and s.get('appliedPolicyGeneration')==p['metadata']['generation'] else None
    p=wait(approved,45)
    put('P-before.json',p)
    assert p['spec']['binding']['podUID']==initial['uid'] and p['spec']['enforcementMode']=='enforce'
    ids=p['status']['appliedCgroupIDs'];gen=p['metadata']['generation']
    assert ids and all(i.isdigit() for i in ids)
    rpc('maps',label='before',ids=ids,port=PORT)
    grid=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'--','/rgr-client',pilot+':'+str(PORT),str(GRID_MS),str(SAMPLES)],
                  stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
    def finish():
        try:grid.stdin.close()
        except Exception:pass
        try:grid.wait(timeout=5)
        except sp.TimeoutExpired:grid.terminate()
    stack.callback(finish)
    first_line=json.loads(grid.stdout.readline())
    assert first_line['ready']
    record('grid.jsonl',kind='ready',**first_line)
    sent=mono()
    grid.stdin.write(('start %d %s\n'%(LEAD_MS,marker)).encode());grid.stdin.flush()
    sent_end=mono()
    cmd=json.loads(grid.stdout.readline())
    got=mono()
    record('grid.jsonl',kind='command',pilot_sent=sent,pilot_sent_end=sent_end,pilot_reply=got,**cmd)
    # The worker read the command between pilot_sent and pilot_reply; its first attempt is LEAD_MS later on the worker clock.
    revoke_at=sent_end+(LEAD_MS+REVOKE_INDEX*GRID_MS)*1_000_000
    collected=threading.Event()
    def collect_grid():
        for raw in grid.stdout:
            line=json.loads(raw)
            record('grid.jsonl',kind='end' if line.get('done') else 'attempt',pilot_seen=mono(),**line)
        collected.set()
    thread=threading.Thread(target=collect_grid,daemon=True);thread.start()
    # The latest signed report before the request must verify and show a compliant, authorised Pod.
    while mono()<revoke_at-3_000_000_000:time.sleep(.05)
    valid=wait(lambda:(signed(gen) or [None])[-1],2.5)
    baseline=appraise(valid,current() or p,'before')
    assert baseline['valid'] and baseline['authorized_and_compliant']
    put('T-before.json',valid)
    while mono()<revoke_at-300_000_000:time.sleep(.05)
    dense.set()
    while mono()<revoke_at:pass
    begin=mono()
    result=sp.run(k+['-n',ns,'delete','aiplacementdecision',name,'-o','name','--wait=false'],capture_output=True,timeout=18)
    end=mono()
    record('api.jsonl',cmd=['-n',ns,'delete'],start=begin,end=end,rc=result.returncode,purpose='revocation')
    put('revoke.json',dict(planned_mono=revoke_at,request_begin=begin,request_end=end,rc=result.returncode,stdout=result.stdout.decode()[:200],
                           grid_origin_estimate_pilot=sent_end+LEAD_MS*1_000_000))
    assert result.returncode==0
    time.sleep(.5);dense.clear()
    # Re-appraise the last pre-revocation report at increasing ages and every later report as it arrives.
    done={valid['metadata']['resourceVersion']}
    ends=sent_end+(LEAD_MS+(SAMPLES-1)*GRID_MS)*1_000_000+3_000_000_000
    pending=[1.0,8.0,16.0,31.0,60.0]
    while mono()<ends:
        age=(mono()-begin)/1e9
        if pending and age>=pending[0]:
            label='old-%gs'%pending[0];pending.pop(0)
            try:appraise(valid,p,label)
            except Exception as e:record('verdicts.jsonl',label=label,error=type(e).__name__)
        for o in signed(gen):
            rv=o['metadata']['resourceVersion']
            if rv in done:continue
            done.add(rv)
            try:appraise(o,current() or p,'later')
            except Exception as e:record('verdicts.jsonl',label='later',rv=rv,error=type(e).__name__)
        time.sleep(.1)
    collected.wait(15)
    later=[o for o in signed(gen) if o['metadata']['resourceVersion']!=valid['metadata']['resourceVersion']]
    if later:put('T-after.json',later[0])
    final=get('aiplacementdecision',check=False)
    if final:
        final['metadata'].pop('annotations',None);final['metadata'].pop('managedFields',None)   # the signed token never leaves the pilot
    put('D-after.json',final if final else dict(absent=True))
    cur=current()
    put('P-after.json',cur if cur else dict(absent=True))
    rpc('maps',label='after',ids=ids,port=PORT)
    rpc('control',port=PORT,label='after')
    time.sleep(.5)
    try:pod('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=all(t.is_alive() for t in threads),grid_rows=len(rows('grid.jsonl'))))

if __name__=='__main__':
    name,arm,mode,trial=sys.argv[1:5]
    ns='run-'+name
    marker='rgr-'+trial[:12]
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
