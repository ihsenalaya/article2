"""One private E3 slot on the pilot VM: one Pod, three levels of alternation between two signed decisions.

A client that has been running in the Pod since before the first policy exists executes witness triples (read a file, execute a program, open a connection)
without a pause. During each level the pilot replaces the signed decision by the next one of the pre-minted sequence (A, B, A, B...) at the frequency of the level,
with a merge patch on a persistent connection. It watches the policy object and the signed evidence, appraises each signed report with the independent verifier and
records everything with its own clock. The expected verdicts are NOT known here: the audit derives them offline from the decision versions.
"""
import base64,contextlib,hashlib,http.client,json,os,re,shutil,signal,socket,ssl,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks
import e3model,rcfg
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
    """TCP echo server of the pilot: every line `<prefix>-L<id>` that starts with the Pod name is echoed and its id is kept, by prefix."""
    while not stopped.is_set():
        try:
            c,_=listener.accept()
        except TimeoutError:
            continue
        with c:
            c.settimeout(2)
            try:line=c.makefile('rb').readline(100)
            except OSError:continue
            m=re.fullmatch(rb'(.*)-L([0-9]+)\n',line)
            if m and m.group(1).startswith(name.encode()):
                t=time.time_ns();i=int(m.group(2))
                with receipts_lock:
                    receipts.setdefault(m.group(1).decode(),set()).add(i)
                    times[i]=t
                try:c.sendall(line)
                except OSError:pass
            else:
                with receipts_lock:receipts['unmatched']=receipts.get('unmatched',set())|{len(receipts.get('unmatched',()))}

def ranges(ids):
    out=[];start=prev=None
    for i in sorted(ids):
        if start is None:start=prev=i
        elif i==prev+1:prev=i
        else:out.append([start,prev]);start=prev=i
    if start is not None:out.append([start,prev])
    return out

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

def diff(old,new):
    """JSON merge patch that turns `old` into `new`."""
    if not isinstance(old,dict) or not isinstance(new,dict):return new
    patch={}
    for key in old:
        if key not in new:patch[key]=None
    for key,value in new.items():
        if key not in old:patch[key]=value
        elif old[key]!=value:
            d=diff(old[key],value) if isinstance(old[key],dict) and isinstance(value,dict) else value
            if d!={}:patch[key]=d
    return patch

class Api:
    """Persistent HTTPS connection to the API server with the credentials of the campaign kubeconfig (kept in a private directory outside the export)."""
    def __init__(self,tmp):
        cfg=json.loads(sp.run(k+['config','view','--raw','--minify','-ojson'],capture_output=True,check=True,timeout=20).stdout)
        cluster=cfg['clusters'][0]['cluster'];user=cfg['users'][0]['user']
        tmp.mkdir(mode=0o700)
        self.ctx=ssl.create_default_context(cadata=base64.b64decode(cluster['certificate-authority-data']).decode())
        self.headers={}
        if 'client-certificate-data' in user:
            (tmp/'c.pem').write_bytes(base64.b64decode(user['client-certificate-data']));(tmp/'k.pem').write_bytes(base64.b64decode(user['client-'+'key-data']))
            self.ctx.load_cert_chain(str(tmp/'c.pem'),str(tmp/'k.pem'))
        else:self.headers['Authorization']='Bearer '+user['token']
        shutil.rmtree(tmp)
        u=cluster['server'].split('://',1)[1]
        self.host,_,port=u.partition(':');self.port=int(port or 443)
        self.conn=None
    def connect(self):
        self.conn=http.client.HTTPSConnection(self.host,self.port,context=self.ctx,timeout=15)
    def request(self,method,path,body=None,ctype='application/json'):
        if self.conn is None:self.connect()
        h=dict(self.headers,**{'Content-Type':ctype,'Accept':'application/json'})
        try:
            self.conn.request(method,path,body=body,headers=h);r=self.conn.getresponse();data=r.read()
        except (OSError,http.client.HTTPException):
            self.connect();self.conn.request(method,path,body=body,headers=h);r=self.conn.getresponse();data=r.read()
        return r.status,data
    def watch(self,path):
        c=http.client.HTTPSConnection(self.host,self.port,context=self.ctx,timeout=None)
        c.request('GET',path,headers=dict(self.headers,Accept='application/json'))
        return c,c.getresponse()

def appraise(obj,p,label,generation):
    received=time.time_ns()
    t0=mono()
    msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],input=json.dumps([obj,p]).encode(),timeout=10)
    report=json.loads(msg)
    record('verdicts.jsonl',received_utc_ns=received,begin_mono=t0,end_mono=mono(),label=label,generation=generation,seq=obj['status']['evidenceSequence'],
           rv=obj['metadata']['resourceVersion'],policy_rv=p['metadata']['resourceVersion'],**report)
    return report['verdict']

def run(stack):
    ls=stack.enter_context(socket.socket());ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);ls.bind((pilot,e3model.ECHO));ls.listen(128);ls.settimeout(.3)
    threads=[threading.Thread(target=serve,args=(ls,e3model.ECHO),daemon=True)]
    for t in threads:t.start()
    def close():
        stopped.set()
        for t in threads:t.join(3)
    stack.callback(close)
    levels=e3model.PILOT_LEVELS if pod_index>=11 else e3model.LEVELS
    put('setup.json',dict(name=name,mode=mode,arm=arm,trial=trial,pod=pod_index,levels=[dict(rate=r,seconds=s) for r,s in levels],boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         start=mono(),utc=time.time_ns()))
    kub('create','namespace',ns)
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=rcfg.POD_SECONDS,
        volumes=[dict(name='client',hostPath=dict(path=str(base/'e3c'),type='File')),
                 dict(name='x',hostPath=dict(path=str(base/'x'),type='Directory')),
                 dict(name='f',hostPath=dict(path=str(base/'f'),type='Directory'))],
        containers=[dict(name='fixture',image=images['busybox'],imagePullPolicy='Never',command=['/bin/sleep',str(rcfg.POD_SECONDS-10)],
            volumeMounts=[dict(name='client',mountPath='/rgr-client/e3c',readOnly=True),dict(name='x',mountPath='/rgr/x',readOnly=True),dict(name='f',mountPath='/rgr/f',readOnly=True)])]))
    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,False))
    put('fixture.json',fixture)
    ctx=kub('config','current-context').decode().strip()
    # signed evidence: the existing collector; policy: our own compact watcher (full objects of the 10 Hz level would be too large)
    path=out/'evidence.jsonl'
    collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,'--namespace','aiops-system','--resource','evidence','--name',name,
        '--duration','%ds'%(rcfg.POD_SECONDS-15),'--out',path],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    def stop(p=collector):
        if p.poll() is None:p.send_signal(signal.SIGTERM)
        try:p.wait(timeout=5)
        except sp.TimeoutExpired:p.kill();p.wait(timeout=5)
    stack.callback(stop)
    wait(lambda:path.exists() and b'WATCH_OPEN' in path.read_bytes(),8)
    # resources of the decision and of the derived policy
    names=kub('api-resources','-oname').decode().split()
    dres=next(x for x in names if x.startswith('aiplacementdecisions.'));pres=next(x for x in names if x.startswith('runtimesecuritypolicies.'))
    def crd_path(res,namespaced_name=None,watch=False):
        plural,group=res.split('.',1)
        crd=json.loads(kub('get','crd',res,'-ojson'))
        version=next(v['name'] for v in crd['spec']['versions'] if v.get('storage'))
        return '/apis/%s/%s/namespaces/%s/%s'%(group,version,ns,plural)
    dpath=crd_path(dres);ppath=crd_path(pres)
    api=Api(base/(name+'.tls'))
    policies={}                       # generation -> latest compact object seen with the full body, for the verifier
    state=dict(last=None)
    def watcher():
        conn,resp=api.watch(ppath+'?watch=1&allowWatchBookmarks=false&fieldSelector=metadata.name%3D'+name)
        while not stopped.is_set():
            line=resp.readline()
            if not line:break
            ev=json.loads(line)
            if ev.get('type') not in ('ADDED','MODIFIED'):continue
            o=ev['object'];st=o.get('status',{});sp_=o.get('spec',{})
            cond=next((c for c in st.get('conditions',[]) if c['type']=='EnforcementReady'),{})
            g=o['metadata']['generation']
            record('policy-watch.jsonl',mono=mono(),utc=time.time_ns(),type=ev['type'],rv=o['metadata']['resourceVersion'],gen=g,ver=sp_.get('binding',{}).get('decisionVersion'),
                   applied=st.get('appliedPolicyGeneration'),decision=st.get('decision'),verification=st.get('verificationStatus'),ready=cond.get('status'),observed=cond.get('observedGeneration'))
            prior=policies.get(g)
            if prior is None or st.get('appliedPolicyGeneration')==g or prior.get('status',{}).get('appliedPolicyGeneration')!=g:policies[g]=o
            state['last']=o
    threading.Thread(target=watcher,daemon=True).start()
    seen=set()
    def appraiser():
        while not stopped.is_set():
            for o in [x for x in objects('evidence') if x.get('status',{}).get('signature',{}).get('signature')]:
                key=(o['status']['evidenceSequence'],o['metadata']['resourceVersion'])
                g=o['status'].get('policyGeneration')
                if key in seen or g not in policies:continue
                seen.add(key)
                if not (out/('P-ev-%d.json'%g)).exists():put('P-ev-%d.json'%g,policies[g])
                try:appraise(o,policies[g],'live',g)
                except Exception as e:record('verdicts.jsonl',label='live',generation=g,error=type(e).__name__)
            time.sleep(0.5)
    threading.Thread(target=appraiser,daemon=True).start()
    wait(lambda:True,0.5)
    initial=json.loads(kub('create','-f','-','-ojson',body=json.dumps(fixture).encode()))['metadata']
    put('initial.json',initial)
    kub('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout=40s')
    first=pod('before')
    client=sp.Popen(k[:2]+['-n',ns,'exec','-i',name,'--','/rgr-client/e3c'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
    def finish():
        try:client.stdin.close()
        except Exception:pass
        try:client.wait(timeout=5)
        except sp.TimeoutExpired:client.terminate()
    stack.callback(finish)
    ready_line=json.loads(client.stdout.readline())
    assert ready_line['ready']==1
    record('ops.jsonl',kind='ready',**ready_line)
    events=dict(level=None,done=threading.Event())
    ended=threading.Event()
    def collect():
        for raw in client.stdout:
            try:line=json.loads(raw)
            except ValueError:
                record('ops.jsonl',kind='garbled',raw=raw.decode('replace')[:120]);continue
            kind='run' if 'run' in line else 'level_start' if 'level_start' in line else 'level_done' if 'level_done' in line else 'end' if 'done' in line else 'info'
            record('ops.jsonl',kind=kind,pilot_seen=mono(),pilot_utc=time.time_ns(),**line)
            if kind=='level_done':events['done'].set()
            if kind=='end':ended.set()
    threading.Thread(target=collect,daemon=True).start()
    def run_level(prefix,seconds,tail=0.0):
        events['done'].clear()
        client.stdin.write(('L %.3f %s\n'%(seconds,prefix)).encode());client.stdin.flush()
        return lambda:events['done'].wait(seconds+20)
    # --- native control: the witness triples without any policy (the cgroup of the Pod is not in the agent's maps)
    waiter=run_level(name+'-c',3.0);assert waiter(),'native control did not end'
    # --- decision 1 (policy A): created, allowed, then waited for until active
    def active(version):
        p=state['last']
        if not p:return None
        s=p.get('status',{})
        return p if (p['metadata']['generation']>=1 and ready(p)=='True' and s.get('decision')=='active' and s.get('verificationStatus')=='Verified'
                     and s.get('appliedPolicyGeneration')==p['metadata']['generation'] and p.get('spec',{}).get('binding',{}).get('decisionVersion')==version) else None
    def ready(p):
        return next((x['status'] for x in p.get('status',{}).get('conditions',[]) if x['type']=='EnforcementReady' and x.get('observedGeneration')==p['metadata']['generation']),None)
    issued=rpc('issue-batch',uid=initial['uid'],label='L0',first=1,count=1,ttl='30m')
    t_issue=mono()
    manifest=json.loads(issued[0]['manifest'])
    kub('create','-f','-',body=json.dumps(manifest).encode())
    kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
    decision('start')
    p0=wait(lambda:active(1),rcfg.CONFIRM_SECONDS)
    put('P-start.json',p0)
    ids=p0['status']['appliedCgroupIDs'];assert ids and all(i.isdigit() for i in ids)
    rpc('maps',label='start',ids=ids)
    record('levels.jsonl',level=0,version=1,letter='A',generation=p0['metadata']['generation'],cgroups=ids,mono=mono(),utc=time.time_ns())
    version=1;current=manifest
    for level,(rate,seconds) in enumerate(levels,1):
        offsets=e3model.schedule(rate,seconds)
        batch=[]
        first_version=version+1
        while len(batch)<len(offsets):
            n=min(250,len(offsets)-len(batch))
            batch+=rpc('issue-batch',uid=initial['uid'],label='L%d'%level,first=first_version+len(batch),count=n,ttl='30m')
        manifests=[json.loads(b['manifest']) for b in batch]
        patches=[];prev=current
        for m in manifests:
            patches.append(json.dumps(diff(prev,m),separators=(',',':')).encode());prev=m
        prefix='%s-%d'%(name,level)
        lead=2.0;tail=5.0
        waiter=run_level(prefix,lead+seconds+tail)
        t_zero=time.monotonic()+lead
        record('levels.jsonl',level=level,rate=rate,seconds=seconds,updates=len(offsets),first_version=first_version,prefix=prefix,start_mono=mono(),start_utc=time.time_ns(),lead=lead,tail=tail)
        for i,off in enumerate(offsets):
            due=t_zero+off
            while True:
                now=time.monotonic()
                if now>=due:break
                time.sleep(min(0.005,due-now))
            v=first_version+i
            t_real=time.time_ns();t_mono=mono()
            try:status,data=api.request('PATCH',dpath+'/'+name,body=patches[i],ctype='application/merge-patch+json')
            except Exception as e:status,data=0,repr(e).encode()
            t_resp=mono()
            record('updates.jsonl',level=level,i=i,version=v,letter=e3model.letter(v),due_offset=off,late_ms=(time.monotonic()-due)*1000.0,submit_utc=t_real,submit_mono=t_mono,resp_mono=t_resp,http=status,
                   token_sha256=batch[i]['token_sha256'])
            if status!=200:(base/(name+'.diagnostic')).write_bytes(data[:2000])
        version=first_version+len(offsets)-1;current=manifests[-1]
        assert waiter(),'level did not end'
        record('levels.jsonl',level=level,end_mono=mono(),end_utc=time.time_ns(),last_version=version)
        time.sleep(rcfg.SETTLE_SECONDS)
        p=state['last'];ids=p['status']['appliedCgroupIDs']
        rpc('maps',label='L%d'%level,ids=ids)
        record('levels.jsonl',level=level,maps_mono=mono(),maps_generation=p['metadata']['generation'],maps_version=p['spec']['binding']['decisionVersion'],applied=p['status'].get('appliedPolicyGeneration'))
    time.sleep(12.0)
    client.stdin.write(b'Q\n');client.stdin.flush()
    ended.wait(10)
    alive=all(t.is_alive() for t in threads)
    stopped.set()
    time.sleep(1.0)
    with receipts_lock:
        want={r[k_] for r in rows('ops.jsonl') if r.get('kind')=='run' for k_ in ('id0','id1')}
        put('receiver.json',dict(ranges={k_:ranges(v) for k_,v in receipts.items()},times={str(i):times[i] for i in sorted(want) if i in times}))
    final=get('aiplacementdecision',check=False)
    if final:
        final['metadata'].pop('annotations',None);final['metadata'].pop('managedFields',None)
    put('D-final.json',final if final else dict(absent=True))
    cur=state['last']
    put('P-final.json',cur if cur else dict(absent=True))
    try:pod('after')
    except Exception:put('pod-after.json',dict(unavailable=True))
    put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=alive,updates=len(rows('updates.jsonl'))))

def objects(kind):
    return [x['object'] for x in rows(kind+'.jsonl') if 'object' in x and x.get('type')!='BOOKMARK']

if __name__=='__main__':
    name,arm,mode,trial,pod_arg=sys.argv[1:6]
    ns='run-'+name
    pod_index=int(pod_arg)
    out=base/name;out.mkdir(mode=0o700)
    images=json.loads((base/'images.json').read_text())
    stopped=threading.Event()
    receipts={};times={};receipts_lock=threading.Lock()
    with contextlib.ExitStack() as stack:
        run(stack)
    print(json.dumps(dict(op='done')),flush=True)
