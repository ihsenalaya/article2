"""One private REXT slot on the pilot VM: one Pod, one signed decision, revoked by status while the Pod stays active.

The orchestrator mints the signed decision (the signing key never leaves it). The pilot installs it, waits until the agent reports it applied and asks
the orchestrator to read the kernel rule tables. A helper process, started in the Pod BEFORE the policy exists, then performs the operations of the
case: baseline operations that must succeed, the revocation (decision status -> revoked, the decision object stays), a probe that finds the first
refused new connection, and the operations that the protocol of R2.2 asks about. Results come back on the helper's standard output; external
receivers on the pilot (TCP echo, TCP push, UDP) log what they accept, with the pilot clock. For the restart case the daemon that is the entry point of
the container probes by itself after the restart and prints to the container log. The expectations are NOT known here: the audit judges offline."""
import base64,contextlib,hashlib,json,os,queue,signal,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
import xmodel,rcfg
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

def pod(label,fresh=True):
    p=get('pod')
    c=p['status']['containerStatuses'][0]
    info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],
              running='running' in c['state'],restarts=c['restartCount'],state=list(c['state'])[0],reason=(c['state'].get('waiting') or c['state'].get('terminated') or {}).get('reason'))
    put('pod-'+label+'.json',info)
    if fresh:assert info['running'] and info['restarts']==0 and info['node']==worker
    return info


def rec6(line,port,**more):
    record('receiver.jsonl',host=pilot,port=port,mono=mono(),utc=time.time_ns(),**more)

def serve_echo(listener):
    while not stopped.is_set():
        try:c,_=listener.accept()
        except TimeoutError:continue
        with c:
            c.settimeout(2)
            try:line=c.makefile('rb').readline(100)
            except OSError:continue
            if line.startswith((name+'-').encode()):
                rec6(line,xmodel.ECHO,marker=line.decode().strip(),kind='echo')
                c.sendall(line)
            else:rec6(line,xmodel.ECHO,error='unmatched')

def serve_push(listener):
    """Accepts connections and numbers them in the order of arrival. A connection receives one line when the pilot sets its event and every line it sends is logged."""
    number=[0]
    def one(c,n):
        with c:
            c.settimeout(0.3)
            sent=False;buf=b'';end=time.monotonic()+rcfg.POD_SECONDS
            rec6(b'',xmodel.PUSH,kind='accept',conn=n)
            while not stopped.is_set() and time.monotonic()<end:
                if not sent and pushes[n].is_set():
                    msg=(name+'-push%d'%n).encode()
                    try:c.sendall(msg+b'\n')
                    except OSError:break
                    sent=True;rec6(msg,xmodel.PUSH,kind='push',conn=n,marker=msg.decode())
                try:data=c.recv(200)
                except TimeoutError:continue
                except OSError:break
                if not data:break
                buf+=data
                while b'\n' in buf:
                    line,buf=buf.split(b'\n',1)
                    if line.startswith((name+'-').encode()):rec6(line,xmodel.PUSH,kind='line',conn=n,marker=line.decode())
    while not stopped.is_set():
        try:c,_=listener.accept()
        except TimeoutError:continue
        number[0]+=1
        if number[0] in pushes:threading.Thread(target=one,args=(c,number[0]),daemon=True).start()
        else:c.close()

def serve_udp(sock):
    while not stopped.is_set():
        try:data,addr=sock.recvfrom(300)
        except TimeoutError:continue
        for line in data.splitlines():
            if line.startswith((name+'-').encode()):rec6(line,xmodel.UDP,marker=line.decode(),kind='udp')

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

def appraise(obj,p,label):
    received=time.time_ns()
    t0=mono()
    msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],input=json.dumps([obj,p]).encode(),timeout=8)
    report=json.loads(msg)
    record('verdicts.jsonl',received_utc_ns=received,begin_mono=t0,end_mono=mono(),label=label,seq=obj['status']['evidenceSequence'],
           rv=obj['metadata']['resourceVersion'],policy_rv=p['metadata']['resourceVersion'],**report)
    return report['verdict']

def run(stack):
    def listener(port,kind=socket.SOCK_STREAM):
        s=stack.enter_context(socket.socket(socket.AF_INET,kind))
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind((pilot,port))
        if kind==socket.SOCK_STREAM:s.listen(64)
        s.settimeout(.3)
        return s
    threads=[threading.Thread(target=f,args=(listener(p,k),),daemon=True) for f,p,k in
             ((serve_echo,xmodel.ECHO,socket.SOCK_STREAM),(serve_push,xmodel.PUSH,socket.SOCK_STREAM),(serve_udp,xmodel.UDP,socket.SOCK_DGRAM))]
    for t in threads:t.start()
    def close():
        stopped.set()
        for t in threads:t.join(3)
    stack.callback(close)
    put('setup.json',dict(name=name,mode=mode,arm=arm,trial=trial,case=case,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),utc=time.time_ns()))
    rpc('prepare')
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,runtimeClassName='rgstartup',restartPolicy='Always',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,
        volumes=[dict(name='client',hostPath=dict(path=str(base/'xc'),type='File')),
                 dict(name='f',hostPath=dict(path=str(base/'f'),type='Directory')),
                 dict(name='w',hostPath=dict(path=str(base/'w'/name),type='Directory')),
                 dict(name='state',emptyDir={})],
        containers=[dict(name='probe',image=images['busybox'],imagePullPolicy='Never',command=[xmodel.CLIENT,'daemon'],env=[dict(name='RG_POD',value=name)],
            volumeMounts=[dict(name='client',mountPath=xmodel.CLIENT,readOnly=True),dict(name='f',mountPath='/rgr/f',readOnly=True),
                          dict(name='w',mountPath='/rgr/w'),dict(name='state',mountPath='/state')])]))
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
    target=dict(name=name,namespace=ns)
    # --- policy: one signed decision, installed and confirmed active
    issued=rpc('issue',uid=initial['uid'],policy=1,generation=1)
    manifest=base64.b64decode(issued['raw'])
    kub('create','-f','-',body=manifest)
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
    d=decision('g01')
    assert d['status']['decision']=='allow' and d['token_sha256']==issued['token_sha256'] and d['spec']['targetRef']==target
    def active():
        p=current();s=p.get('status',{})
        return p if (p and ready(p)=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified'
                     and s.get('appliedPolicyGeneration')==p['metadata']['generation'] and p.get('spec',{}).get('binding',{}).get('decisionVersion')==1) else None
    p=wait(active,rcfg.CONFIRM_SECONDS)
    put('P-g01.json',p)
    assert p['spec']['binding']['podUID']==initial['uid'] and p['spec']['enforcementMode']=='enforce'
    ids=p['status']['appliedCgroupIDs']
    assert ids and all(i.isdigit() for i in ids)
    rpc('maps',label='g01',ids=ids)
    # The container is held by the startup gate until the policy is active: wait for it to run, then start the helper.
    def pod_ready():
        live=get('pod',check=False)
        return live if live and any(c['type']=='Ready' and c['status']=='True' for c in live.get('status',{}).get('conditions',[])) else None
    wait(pod_ready,rcfg.READY_SECONDS)
    first=pod('before')
    # The Pod was created under the startup gate: its container started only once the policy was active. The helper therefore runs under the policy and is allowed by it.
    client=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'--',xmodel.CLIENT,'helper'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
    def finish():
        try:client.stdin.close()
        except Exception:pass
        try:client.wait(timeout=5)
        except sp.TimeoutExpired:client.terminate()
    stack.callback(finish)
    ready_line=json.loads(client.stdout.readline())
    assert ready_line['ready']
    record('ops.jsonl',kind='ready',**ready_line)
    results=queue.Queue()
    def collect():
        for raw in client.stdout:
            try:line=json.loads(raw)
            except ValueError:
                record('ops.jsonl',kind='garbled',raw=raw.decode('replace')[:120]);continue
            if 'i' in line and 'cls' in line:results.put(line)
            elif 'l6' in line:record('listener6.jsonl',pilot_seen=mono(),**line)
            else:record('ops.jsonl',kind='end' if line.get('done') else 'info',pilot_seen=mono(),**line)
    threading.Thread(target=collect,daemon=True).start()
    def cmd(op,phase,line,wait_s=12):
        marker='%s-%s-%s'%(name,phase,op)
        text=line.replace('{m}',marker)
        t_send=mono()
        client.stdin.write((text+'\n').encode());client.stdin.flush()
        try:res=results.get(timeout=wait_s)
        except queue.Empty:
            record('ops.jsonl',kind='op',op=op,phase=phase,cmd=text,marker=marker,pilot_send=t_send,missing=True);return None
        record('ops.jsonl',kind='op',op=op,phase=phase,cmd=text,marker=marker,pilot_send=t_send,pilot_seen=mono(),**res)
        return res
    if case=='case3':rpc('maps',label='a00',ids=[])
    marks=dict(active=mono())
    # --- opening of the descriptors, baseline operations (positive controls)
    for line in xmodel.OPEN[case]:
        res=cmd('open','o',line)
        assert res and res['ok'],'open failed: '+line
    for op,line in xmodel.BASELINE[case]:
        if op=='fd_recv':pushes[1].set()
        cmd(op,'b',line)
    marks['baseline_done']=mono()
    # --- revocation by status, then the probe for the first refused new connection
    marks['revoke_request']=mono();marks['revoke_request_utc']=time.time_ns()
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"revoked"}}')
    marks['revoke_patched']=mono()
    # The signed report that says revoked is collected and verified at once, in parallel with the operations, so that its authorization currency is judged when it appears.
    def revoked_report():
        for o in reversed(objects('evidence')):
            t=o.get('status',{})
            if t.get('signature',{}).get('signature') and t.get('authorizationState')=='revoked':return o
        return None
    tmarks={}
    def report_job():
        tmarks['report_wait_start']=mono()
        try:
            report=wait(revoked_report,rcfg.REPORT_SECONDS)
            tmarks['report_seen']=mono()
            put('T-revoked.json',report)
            # Two appraisals with the verifier: against the policy that was active (the one the report's decision and policy hashes come from), and against the
            # policy object as the revocation left it (its spec is emptied and its generation is advanced).
            appraise(report,p,'revoked')
            cur=current()
            if cur:appraise(report,cur,'revoked-policy')
            tmarks['report_appraised']=mono()
        except Exception as e:
            record('ops.jsonl',kind='info',note='no verified revoked report: '+type(e).__name__)
    tthread=threading.Thread(target=report_job,daemon=True);tthread.start()
    refused=None;extra=0
    end=time.monotonic()+rcfg.REVOKE_WAIT_SECONDS
    n=0
    while time.monotonic()<end:
        res=cmd('probe','v%03d'%n,'C %s %d {m}'%(xmodel.HOST,xmodel.ECHO));n+=1
        if res and not res['ok'] and res['errno']==1:
            if refused is None:refused=mono();marks['first_refusal']=refused
            extra+=1
            if extra>=rcfg.CONFIRM_PROBES:break
        elif refused is not None:
            marks['refusal_not_durable']=mono();break
        time.sleep(0.1)
    marks['probe_done']=mono()
    cur=current()
    put('P-revoked.json',cur if cur else dict(absent=True))
    decision('revoked')
    rpc('maps',label='r01',ids=ids)
    if refused is not None:
        # --- the operations of the case
        if case in ('case4','case5'):
            for op,line in xmodel.AFTER[case]:
                if op=='fd_recv':pushes[2].set()
                cmd(op,'a',line)
            marks['after_done']=mono()
        else:
            before=pod('before-restart',fresh=False)
            marks['kill']=mono();marks['kill_utc']=time.time_ns()
            cmd('kill','a','K',wait_s=8)
            # The restarted container is created under the startup gate. For a revoked Pod the gate never replies: the start is held until the hook
            # times out and the kubelet reports a start error. Either outcome ends the wait; the audit tells them apart from the logs and the gate lines.
            def settled():
                info=pod('restarted',fresh=False)
                if info['restarts']<1:return None
                if info['running']:return info
                return info if info['state']=='waiting' and info['reason'] in ('RunContainerError','CreateContainerError','CrashLoopBackOff') else None
            outcome=None
            try:outcome=wait(settled,rcfg.RESTART_SECONDS)
            except RuntimeError:record('ops.jsonl',kind='info',note='restart outcome not observed')
            def probe_done():
                try:log=kub('-n',ns,'logs',name,'-c','probe',check=False).decode(errors='replace')
                except Exception:return None
                return log if '"probe_done"' in log else None
            if outcome and outcome['running']:
                try:log=wait(probe_done,rcfg.PROBE_SECONDS)
                except RuntimeError:
                    log=kub('-n',ns,'logs',name,'-c','probe',check=False).decode(errors='replace')
            else:log=kub('-n',ns,'logs',name,'-c','probe',check=False).decode(errors='replace')
            put('daemon.log',log.encode())
            prev=kub('-n',ns,'logs',name,'-c','probe','--previous',check=False)
            put('daemon-previous.log',prev)
            marks['restart_done']=mono()
            rpc('maps',label='a01',ids=[])
    # --- the signed report that says revoked was collected by the thread above, while the operations ran
    tthread.join(rcfg.REPORT_SECONDS+15)
    marks.update(tmarks)
    put('marks.json',marks)
    time.sleep(0.5)
    try:client.stdin.write(b'Q\n');client.stdin.flush()
    except OSError:pass                                  # the helper died with the restarted container (case 3)
    final=get('aiplacementdecision',check=False)
    if final:
        final['metadata'].pop('annotations',None);final['metadata'].pop('managedFields',None)
    put('D-final.json',final if final else dict(absent=True))
    cur=current()
    put('P-final.json',cur if cur else dict(absent=True))
    try:pod('after',fresh=False)
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=all(t.is_alive() for t in threads),refused=refused is not None))

if __name__=='__main__':
    name,arm,mode,trial,case=sys.argv[1:6]
    ns='run-'+name
    pushes={1:threading.Event(),2:threading.Event()}
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
