"""One private V22 slot on the pilot VM: one Pod, PER_POD policies applied one after the other as successive generations of the same decision.

For every generation the orchestrator mints a signed decision for the next policy (never an issuer key in this process). The pilot installs it
(creation for the first, replacement for the next ones), waits until the agent reports the new generation applied, asks the orchestrator to read
the kernel rule tables of the Pod's cgroups, and only then sends the 50 operations of the policy to a client that has been running in the Pod
since before the first policy existed. Results come back on the client's stdout; external receivers on the pilot and on the worker node log every
connection they accept. The expected verdicts are NOT known here: the oracle runs offline in the audit."""
import base64,contextlib,hashlib,json,os,signal,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
import v22model,rcfg
base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
host='10.44.1.20'
pilot=clocks.PILOT
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign','--request-timeout=15s']
mono=time.monotonic_ns
os.umask(0o077)

def put(file,data):
    if not isinstance(data,bytes):
        data=json.dumps(data,indent=2).encode()+b'\n'
    (out/file).write_bytes(data)

def record(file,**data):
    with (out/file).open('a') as f:
        f.write(json.dumps(data,separators=(',',':'))+'\n')

def exchange(op,**params):
    print(json.dumps(dict(op=op,**params)),flush=True)
    data=json.loads(sys.stdin.readline())
    if not data['ok']:
        raise RuntimeError('external control '+op)
    return data['value']
rpc=exchange

def kub(*args,body=None,check=True):
    before=mono()
    p=sp.run(k+list(args),input=body,capture_output=True,timeout=25)
    record('api.jsonl',cmd=list(args[:3]),start=before,end=mono(),rc=p.returncode)
    if p.returncode and check:
        (base/(name+'.diagnostic')).write_bytes(p.stderr)    # admission diagnostics can hold a token: never copied to the public journal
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

def serve(listener,port):
    """TCP echo server of the pilot: every line that starts with the Pod name is logged with the pilot clock and echoed."""
    while not stopped.is_set():
        try:
            c,_=listener.accept()
        except TimeoutError:
            continue
        with c:
            c.settimeout(2)
            try:line=c.makefile('rb').readline(100)
            except OSError:continue
            if line.startswith((name+'-').encode()):
                record('receiver.jsonl',host=pilot,port=port,mono=mono(),utc=time.time_ns(),marker=line.decode().strip(),kind='echo')
                c.sendall(line)
            else:record('receiver.jsonl',host=pilot,port=port,mono=mono(),error='unmatched')

def serve_udp(sock):
    """UDP receiver of the pilot: every datagram that starts with the Pod name is logged."""
    while not stopped.is_set():
        try:data,addr=sock.recvfrom(300)
        except TimeoutError:continue
        for line in data.splitlines():
            if line.startswith((name+'-').encode()):record('receiver.jsonl',host=pilot,port=v22model.UDP,mono=mono(),utc=time.time_ns(),marker=line.decode(),kind='udp')

def wait(fn,limit=20):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        result=fn()
        if result:return result
        time.sleep(0.1)
    raise RuntimeError('timeout '+fn.__name__)

def rows(file):
    path=out/file
    return [json.loads(x) for x in path.read_bytes().splitlines(True) if x.endswith(b'\n')] if path.exists() else []

def objects(kind):
    return [x['object'] for x in rows(kind+'.jsonl') if 'object' in x and x.get('type')!='BOOKMARK']

def ready(p):
    return next((x['status'] for x in p.get('status',{}).get('conditions',[]) if x['type']=='EnforcementReady'
                 and x.get('observedGeneration')==p['metadata']['generation']),None)

def current():
    p=objects('policy')
    return p[-1] if p else {}

def signed(generation):
    return [o for o in objects('evidence') if o.get('status',{}).get('signature',{}).get('signature') and o['status'].get('policyGeneration')==generation]

def appraise(obj,p,label,generation):
    received=time.time_ns()
    t0=mono()
    msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],input=json.dumps([obj,p]).encode(),timeout=10)
    report=json.loads(msg)
    record('verdicts.jsonl',received_utc_ns=received,begin_mono=t0,end_mono=mono(),label=label,generation=generation,seq=obj['status']['evidenceSequence'],
           rv=obj['metadata']['resourceVersion'],policy_rv=p['metadata']['resourceVersion'],**report)
    return report['verdict']

def op_lines(ops,g):
    """The command lines of the client for the operations of generation g (0 is the native control). Markers are unique per operation."""
    return ['V%d %s-g%02d-%02d'%(o['n'],name,g,o['i']) for o in ops]

def run(stack):
    ls=stack.enter_context(socket.socket());ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);ls.bind((pilot,v22model.ECHO));ls.listen(64);ls.settimeout(.3)
    us=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM));us.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);us.bind((pilot,v22model.UDP));us.settimeout(.3)
    threads=[threading.Thread(target=serve,args=(ls,v22model.ECHO),daemon=True),threading.Thread(target=serve_udp,args=(us,),daemon=True)]
    for t in threads:t.start()
    def close():
        stopped.set()
        for t in threads:t.join(3)
    stack.callback(close)
    put('setup.json',dict(name=name,mode=mode,arm=arm,trial=trial,pod=pod_index,policies=policies,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         start=mono(),utc=time.time_ns(),ops=sum(len(v22model.operations(pod_index,p)) for p in policies),control=len(v22model.control_operations(pod_index))))
    rpc('prepare')
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,
        volumes=[dict(name='client',hostPath=dict(path=str(base/'v22c'),type='File')),
                 dict(name='x',hostPath=dict(path=str(base/'x'),type='Directory')),
                 dict(name='f',hostPath=dict(path=str(base/'f'),type='Directory')),
                 dict(name='m',hostPath=dict(path=str(base/'m'),type='Directory')),
                 dict(name='w',hostPath=dict(path=str(base/'w'/name),type='Directory'))],
        containers=[dict(name='fixture',image=images['busybox'],imagePullPolicy='Never',command=['/bin/sleep',str(rcfg.POD_SECONDS-10)],
            securityContext=dict(capabilities=dict(add=['SYS_ADMIN','NET_RAW']),seccompProfile=dict(type='Unconfined'),appArmorProfile=dict(type='Unconfined')),
            volumeMounts=[dict(name='client',mountPath='/rgr-client/v22c',readOnly=True),dict(name='x',mountPath='/rgr/x',readOnly=True),
                          dict(name='f',mountPath='/rgr/f',readOnly=True),dict(name='m',mountPath='/rgr/m',readOnly=True),dict(name='w',mountPath='/rgr/w')])]))
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    put('fixture.json',fixture)
    ctx=kub('config','current-context').decode().strip()
    for resource,namespace in [('policy',ns),('evidence','aiops-system')]:
        path=out/(resource+'.jsonl')
        collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,
            '--namespace',namespace,'--resource',resource,'--name',name,'--duration','%ds'%(rcfg.POD_SECONDS-15),'--out',path],
            stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop(p=collector):
            if p.poll() is None:p.send_signal(signal.SIGTERM)
            p.wait(timeout=5)
        stack.callback(stop)
        wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    first=pod('before')
    # The client starts now, before any policy exists, so that its own exec is not judged by a policy under test.
    client=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'--','/rgr-client/v22c'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
    def finish():
        try:client.stdin.close()
        except Exception:pass
        try:client.wait(timeout=5)
        except sp.TimeoutExpired:client.terminate()
    stack.callback(finish)
    ready_line=json.loads(client.stdout.readline())
    assert ready_line['ready']
    record('ops.jsonl',kind='ready',**ready_line)
    got=[]
    changed=threading.Event()
    state=dict(g=0,base=0)
    def collect():
        for raw in client.stdout:
            try:line=json.loads(raw)
            except ValueError:
                record('ops.jsonl',kind='garbled',raw=raw.decode('replace')[:120]);continue
            if 'l6' in line or 'u6' in line:
                record('receiver6.jsonl',pilot_seen=mono(),**line)
                continue
            kind='end' if line.get('done') else ('op' if 'n' in line else 'info')
            if kind=='op':
                line['client_i']=line['i']                       # the client counts all operations of the Pod; the index recorded is the one inside the generation
                line['i']=line['i']-state['base']
            record('ops.jsonl',kind=kind,generation=state['g'],pilot_seen=mono(),**line)
            if kind=='op':got.append(line)
            changed.set()
    threading.Thread(target=collect,daemon=True).start()
    def send(ops,g):
        """Send the operations of one generation and wait for every result."""
        state['base']=len(got)
        state['g']=g
        count=len(got)
        lines=op_lines(ops,g)
        t_send=mono()
        client.stdin.write(('\n'.join(lines)+'\n').encode());client.stdin.flush()
        t_sent=mono()
        end=time.monotonic()+60
        while len(got)<count+len(lines) and time.monotonic()<end:
            changed.wait(0.2);changed.clear()
        assert len(got)-count==len(lines),'operation results missing'
        return t_send,t_sent,len(got)-count
    # --- native control: the 22 variants once, before any policy exists (the cgroup of the Pod is not in the agent's maps)
    t_send,t_sent,n_res=send(v22model.control_operations(pod_index),0)
    record('gens.jsonl',generation=0,policy=0,send=t_send,sent=t_sent,results=n_res,cgroups=[])
    previous=0
    target=dict(name=name,namespace=ns)
    for g,index in enumerate(policies,1):
        issued=rpc('issue',uid=initial['uid'],policy=index,generation=g)
        t_issue=mono()
        manifest=base64.b64decode(issued['raw'])
        if g==1:
            kub('create','-f','-',body=manifest)
            kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
        else:
            kub('replace','-f','-',body=manifest)
        t_applied=mono()
        d=decision('g%02d'%g)
        assert d['status']['decision']=='allow' and d['token_sha256']==issued['token_sha256'] and d['spec']['targetRef']==target
        def active():
            p=current();s=p.get('status',{})
            return p if (p and p['metadata']['generation']>previous and ready(p)=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified'
                         and s.get('appliedPolicyGeneration')==p['metadata']['generation'] and p.get('spec',{}).get('binding',{}).get('decisionVersion')==g) else None
        p=wait(active,rcfg.CONFIRM_SECONDS)
        t_active=mono()
        put('P-g%02d.json'%g,p)
        assert p['spec']['binding']['podUID']==initial['uid'] and p['spec']['enforcementMode']=='enforce'
        ids=p['status']['appliedCgroupIDs']
        assert ids and all(i.isdigit() for i in ids)
        previous=p['metadata']['generation']
        rpc('maps',label='g%02d'%g,ids=ids)
        t_maps=mono()
        t_send,t_sent,n_res=send(v22model.operations(pod_index,index),g)
        record('gens.jsonl',generation=g,policy=index,policy_generation=previous,issue=t_issue,applied=t_applied,active=t_active,maps=t_maps,send=t_send,sent=t_sent,
               results=n_res,cgroups=ids)
    # evidence per generation, best effort: the latest signed report of each generation, appraised by the independent verifier
    time.sleep(1.0)
    for g in range(1,len(policies)+1):
        pg=json.loads((out/('P-g%02d.json'%g)).read_bytes())
        reports=signed(pg['metadata']['generation'])
        if reports:
            try:appraise(reports[-1],pg,'generation',g)
            except Exception as e:record('verdicts.jsonl',label='generation',generation=g,error=type(e).__name__)
    client.stdin.write(b'Q\n');client.stdin.flush()
    wait(lambda:any(r.get('kind')=='end' for r in rows('ops.jsonl')),10)
    final=get('aiplacementdecision',check=False)
    if final:
        final['metadata'].pop('annotations',None);final['metadata'].pop('managedFields',None)
    put('D-final.json',final if final else dict(absent=True))
    cur=current()
    put('P-final.json',cur if cur else dict(absent=True))
    try:pod('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=all(t.is_alive() for t in threads),ops=len(got)))

if __name__=='__main__':
    name,arm,mode,trial,pod_arg=sys.argv[1:6]
    ns='run-'+name
    pod_index=int(pod_arg)
    policies=v22model.order(pod_index)
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
