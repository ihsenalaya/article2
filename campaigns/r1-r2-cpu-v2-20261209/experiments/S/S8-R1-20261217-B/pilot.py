import binding
"""One private pilot trial. Orchestrator sends a signed fixture on stdin, never an issuer key."""
import base64,contextlib,hashlib,json,os,signal,socket,subprocess as sp,sys,tempfile,threading,time
from pathlib import Path
import probe_private_clocks as clocks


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
            if line.startswith((name+'-').encode()) or line.startswith((trial+'/').encode()):
                record('receiver.jsonl',port=listener.getsockname()[1],mono=mono(),utc=time.time_ns(),marker=line.decode().strip())
                if line.startswith((name+'-').encode()):c.sendall(line)
            else:record('receiver.jsonl',port=listener.getsockname()[1],mono=mono(),error='unmatched')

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
    portinfo=rpc('clock')
    threads=[threading.Thread(target=sync,args=(portinfo['port'],portinfo['nonce']),daemon=True)]
    for port in (32181,32182):
        receiver=stack.enter_context(socket.socket())
        receiver.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        receiver.bind((pilot,port));receiver.listen(256);receiver.settimeout(.3)
        threads.append(threading.Thread(target=serve,args=(receiver,),daemon=True))
    for thread in threads:thread.start()
    def close():
        stopped.set()
        for thread in threads:thread.join(3)
    stack.callback(close)
    put('setup.json',dict(name=name,case=case,arm=arm,trial=trial,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         worker_boot=portinfo['boot'],start=mono(),utc=time.time_ns()))
    def controls(phase):
        for port in (32181,32182):rpc('control',port=port,label=phase+'-'+str(port))
    controls('before')
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=155,
        containers=[dict(name='probe',image=images['common-probe'],imagePullPolicy='Never',command=['/probe'],
        env=[dict(name='GODEBUG',value='asyncpreemptoff=1'),dict(name='RG_S_TRIAL',value=trial),dict(name='RG_S_PILOT',value=pilot)])]))
    if delay:fixture['metadata']['annotations']={'experiment.article2.io/inject-ready-delay-ms':str(delay)}
    if arm=='revision':fixture['spec']['runtimeClassName']='rgstartup'
    if case=='S2':
        resources=[dict(apiVersion='rbac.authorization.k8s.io/v1',kind='Role',metadata=dict(name=name,namespace=ns),
           rules=[dict(apiGroups=['aiops.imperium.io'],resources=['runtimesecuritypolicies'],resourceNames=[name],verbs=['get'])]),
           dict(apiVersion='rbac.authorization.k8s.io/v1',kind='RoleBinding',metadata=dict(name=name,namespace=ns),
           subjects=[dict(kind='ServiceAccount',name='default',namespace=ns)],roleRef=dict(kind='Role',apiGroup='rbac.authorization.k8s.io',name=name))]
        for r in resources:kub('create','-f','-',body=json.dumps(r).encode())
        paths=[dict(serviceAccountToken=dict(path='token',expirationSeconds=3600)),
               dict(configMap=dict(name='kube-root-ca.crt',items=[dict(key='ca.crt',path='ca.crt')]))]
        fixture['spec'].update(volumes=[dict(name='credentials',projected=dict(sources=paths)),dict(name='work',emptyDir={})],
           initContainers=[dict(name='launcher',image=images[arm+'-runtime-guard-launcher'],imagePullPolicy='Never',
            command=['/runtime-guard-launcher'],args=['--policy-name='+name,'--policy-namespace='+ns,'--poll-interval=100ms','--timeout=90s','--hold=0s','--ready-file=/shared/ready'],
            volumeMounts=[dict(name='credentials',mountPath='/var/run/secrets/kubernetes.io/serviceaccount',readOnly=True),dict(name='work',mountPath='/shared')])])
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,case=='S2'))
    put('fixture.json',fixture)
    port=32182
    ctx=kub('config','current-context').decode().strip()
    for resource,namespace in [('policy',ns),('evidence','aiops-system')]:
        path=out/(resource+'.jsonl')
        collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,
            '--namespace',namespace,'--resource',resource,'--name',name,'--duration','165s','--out',path],
            stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop(p=collector):
            if p.poll() is None:p.send_signal(signal.SIGTERM)
            p.wait(timeout=5)
        stack.callback(stop)
        wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    issued=rpc('issue',uid=initial['uid'],port=port)
    kub('create','-f','-',body=base64.b64decode(issued['raw']))
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
    d=decision('before')
    target=dict(name=name,namespace=ns)
    binding.need(d['status']['decision']=='allow' and d['token_sha256']==issued['token_sha256'] and d['spec']['targetRef']==target,'admission')
    expected=dict(uid=initial['uid'],node=worker,boot=portinfo['boot'],trial=trial,launcher=case=='S2',
        image=images['common-probe'],target=target,decision=issued['decision'],decision_id=issued['decision_id'])
    first=None
    floor=None
    limit=time.monotonic()+35
    while time.monotonic()<limit:
        p=current()
        events=objects('evidence')
        entry=dict(mono=mono(),p_rv=p.get('metadata',{}).get('resourceVersion'),t_rv=events[-1]['metadata']['resourceVersion'] if events else None)
        try:
            live=get('pod')
            entry['phase']=live['status']['phase']
            if live['status']['phase'] in ('Succeeded','Failed'):
                record('candidates.jsonl',**entry,reason='app_ended')
                break
            cid=binding.identity(live,expected)
            entry['cid']=cid
            binding.need(p and ready(p)=='True','policy_not_ready')
            if first is None:
                expected.update(generation=p['metadata']['generation'],policy=p['spec']['derivation']['policyHash'])
            snap=rpc('active',uid=expected['uid'],cid=cid)
            entry['snapshot']=snap
            binding.need(snap.get('before') and snap.get('after'),'missing_live_leaf')
            before,after=snap['before'],snap['after']
            binding.continuity(before,after,expected,cid)
            leaf=before['leaf']
            binding.policy(p,expected,leaf)
            binding.maps(snap['maps'],p,leaf,expected['boot'])
            net=p['spec']['networkEgress']
            binding.need(set(net['allowedCIDRs'])==set(issued['cidrs']) and
                p['spec']['exec']==dict(defaultAction='allow') and
                p['spec']['fileAccess']==dict(defaultAction='allow',allowedPathPrefixes=['/dev/null']) and
                p['spec']['deviceAccess']==dict(defaultAction='deny'),'derive_D_fixture')
            if first is None:
                first=before
                floor=max([t['status']['evidenceSequence'] for t in signed(expected['generation'])]+[0])
                put('P-before.json',p)
                record('candidates.jsonl',**entry,reason='first_live_sample',sequence_floor=floor)
                continue
            binding.continuity(first,after,expected,cid)
            reports=signed(expected['generation'],floor)
            binding.need(reports,'waiting_for_new_signed_report')
            obj=reports[-1]
            entry['candidate_rv']=obj['metadata']['resourceVersion']
            binding.need(not obj['status'].get('dropCount',0) and not obj['status'].get('eventsDroppedSinceLastEvidence',0),'reported_loss')
            binding.proof(obj,p,expected,True,floor,first['utc'],after['utc'])
            verdict=appraise(obj,p,'application')
            binding.proof(obj,p,expected,verdict.get('valid') is True,floor,first['utc'],after['utc'])
            current_p=current()
            binding.policy(current_p,expected,leaf)
            binding.need(current_p['metadata']['uid']==p['metadata']['uid'],'policy_replaced')
            binding.need(binding.identity(get('pod'),expected)==cid,'container_changed')
            final_d=decision('final')
            binding.need(final_d['token_sha256']==issued['token_sha256'] and final_d['status']['decision']=='allow' and
                final_d['metadata']['uid']==d['metadata']['uid'] and time.time()<issued['expires'],'decision_changed')
            put('P-active.json',p)
            put('T-active.json',obj)
            put('maps-active.json',snap['maps'])
            put('identity.json',dict(expected=expected,first=first,before=before,after=after,floor=floor))
            record('candidates.jsonl',**entry,reason='eligible_capture')
            break
        except (ValueError,KeyError,StopIteration) as error:
            record('candidates.jsonl',**entry,reason=str(error)[:100])
        time.sleep(.10)
    put('collection.json',dict(selected=(out/'identity.json').exists(),end_ns=mono()))
    def finished():
        obj=get('pod')
        return obj if obj['status']['phase'] in ['Succeeded','Failed'] else None
    final=wait(finished,35)
    put('pod.json',final['status'])
    for c in (['launcher','probe'] if case=='S2' else ['probe']):
        put(c+'.jsonl',kub('-n',ns,'logs',name,'-c',c))
    controls('after')
    time.sleep(.5)
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=all(t.is_alive() for t in threads)))

if __name__=='__main__':
    name,arm,case,trial=sys.argv[1:5]
    delay=int(sys.argv[5]) if len(sys.argv)>5 else 0
    ns='run-'+name
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
