"""Run on the registered pilot. Stream public Kubernetes journals out continuously.
The control channel is stdin. Private signed manifests never go to stdout.
"""
import base64,concurrent.futures as cf,hashlib,http.client,json,os,queue,ssl,subprocess as sp,sys,tempfile,threading,time,zlib
from pathlib import Path
os.umask(0o077)
mono=time.monotonic_ns
N=10**9
base=Path(__file__).resolve().parent
pins=json.loads((base/'pins.json').read_text())
k=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign']
lock=threading.Lock()
def emit(kind,**row):
    row.setdefault('mono_ns',mono())
    msg=json.dumps(dict(kind=kind,**row),separators=(',',':'))
    if len(msg)>1200:msg='Z'+base64.b64encode(zlib.compress(msg.encode(),2)).decode()
    with lock:print(msg,flush=True)
def rpc(op,**row):
    emit('request',op=op,**row)
    return json.loads(sys.stdin.readline())
def setup():
    cfg=json.loads(sp.run(k+['config','view','--raw','--minify','-ojson'],capture_output=True,check=True,timeout=15).stdout)
    user=cfg['users'][0]['user']
    cluster=cfg['clusters'][0]['cluster']
    host,_,port=cluster['server'].split('://')[1].partition(':')
    ctx=ssl.create_default_context(cadata=base64.b64decode(cluster['certificate-authority-data']).decode())
    with tempfile.TemporaryDirectory() as d:
        for x,y in [('cert','certificate'),('key','key')]:
            Path(d,x).write_bytes(base64.b64decode(user['client-'+y+'-data']))
        ctx.load_cert_chain(d+'/cert',d+'/key')
    return lambda:http.client.HTTPSConnection(host,int(port or 443),context=ctx,timeout=40)
connect=setup()
local=threading.local()
def api(method,path,body=None):
    if not hasattr(local,'conn'):local.conn=connect()
    c=local.conn
    header='application/merge-patch+json' if method=='PATCH' else 'application/json'
    c.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers={'Accept':'application/json','Content-Type':header})
    r=c.getresponse()
    content=r.read()
    if r.status not in (200,201,202):
        emit('api_error',method=method,path=path,status=r.status,reason=json.loads(content).get('reason'))
        raise RuntimeError('API '+method+' '+path+' '+str(r.status))
    return r.status,json.loads(content)
def wait(t):
    while mono()<t:time.sleep(min(0.1,max(0,t-mono())/N))
def active(p):
    s=p.get('status',{})
    g=p['metadata']['generation']
    return s.get('verificationStatus')=='Verified' and s.get('decision')=='active' and s.get('appliedPolicyGeneration')==g and any(
        c['type']=='EnforcementReady' and c['status']=='True' and c.get('observedGeneration')==g for c in s.get('conditions',[]))
def ready(p):
    s=p.get('status',{})
    return s.get('phase')=='Running' and any(x['type']=='Ready' and x['status']=='True' for x in s.get('conditions',[]))
def appraise(t,received):
    name=t['metadata']['name']
    rv=t['metadata']['resourceVersion']
    gen=t['status']['policyGeneration']
    p=policies.get((name,gen))
    for _ in range(100):
        if p and active(p):break
        time.sleep(.02)
        p=policies.get((name,gen))
    if not p:
        emit('unmatched',name=name,rv=rv,generation=gen)
        return
    now=time.time_ns()
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d)
        (folder/'evidence.json').write_text(json.dumps(t))
        (folder/'policy.json').write_text(json.dumps(p))
        args=['--max-age','45s','--max-authorization-age','45s','--evidence-file','evidence.json','--policy-file','policy.json','--public-key-hex',pins[t['spec']['nodeName']],'--now-unix',str(now//N)]
        start=mono()
        v=sp.run([base/'verify-evidence',*args],cwd=d,capture_output=True,timeout=12)
        emit('verdict',name=name,rv=rv,received=received,begin_ns=start,now=now,policy_rv=p['metadata']['resourceVersion'],
             rc=v.returncode,options=args,result=json.loads(v.stdout),stderr=v.stderr.decode())
def watch(kind,path,event):
    _,initial=api('GET',path+'?limit=1')
    rv=initial['metadata']['resourceVersion']
    while not done.is_set():
        c=connect()
        c.request('GET',path+'?watch=1&timeoutSeconds=24&resourceVersion='+rv)
        resp=c.getresponse()
        assert resp.status==200,resp.status
        event.set()
        for line in resp:
            t=mono()
            if done.is_set():break
            row=json.loads(line)
            assert row['type']!='ERROR',row['type']
            o=row['object']
            m=o['metadata']
            rv=m['resourceVersion']
            name=m['name']
            if name not in names:continue
            m.pop('managedFields',None)
            emit(kind,mono_ns=t,obj=o,event=row['type'])
            if kind=='policy':
                policies[name,m['generation']]=o
                current[name]=o
            elif kind=='pod':pods[name]=o
            elif o.get('status',{}).get('signature',{}).get('signature') and row['type']!='DELETED':
                jobs.append(pool.submit(appraise,o,t))
        c.close()

def manifest(name):
    node=names[name]
    spec=dict(nodeSelector={'kubernetes.io/hostname':node},runtimeClassName='rgstartup',restartPolicy='Never',
        automountServiceAccountToken=False,terminationGracePeriodSeconds=1,activeDeadlineSeconds=1500,
        volumes=[dict(name='bin',hostPath=dict(path=str(base),type='Directory')),
                 dict(name='data',hostPath=dict(path=str(base.parent/'run'/name),type='Directory'))],
        containers=[dict(name='probe',image=slot['image'],imagePullPolicy='Never',command=[str(base/'generator')],
        securityContext=dict(runAsUser=65532,runAsGroup=65532,runAsNonRoot=True,allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])),
        volumeMounts=[dict(name='bin',mountPath=str(base),readOnly=True),dict(name='data',mountPath='/data')])])
    return dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),spec=spec)

def create(n):
    start=mono()
    _,o=api('POST',ppath,manifest(n))
    emit('created',name=n,uid=o['metadata']['uid'],begin_ns=start)
    return o['metadata']['uid']
def apply(n,v,obj):
    tok=obj['metadata']['annotations']['ai.sovereign.io/placement-token']
    sha=hashlib.sha256(tok.encode()).hexdigest()
    canonical=hashlib.sha256(json.dumps(json.loads(tok),sort_keys=True,separators=(',',':')).encode()).hexdigest()
    start=mono()
    if v==1:
        api('POST',dpath,obj)
        status,_=api('PATCH',dpath+'/'+n+'/status',{'status':{'decision':'allow'}})
    else:
        status,_=api('PATCH',dpath+'/'+n,dict(metadata=dict(annotations=obj['metadata']['annotations'])))
    emit('initial' if v==1 else 'update',name=n,version=v,begin_ns=start,status=status,token_sha256=sha,token_hash=canonical)
def health():
    for f in watchers:
        if f.done():
            f.result()
            raise RuntimeError('watch ended')
def run():
    global ns,ppath,dpath,slot,names,policies,current,pods,done,jobs,pool,watchers
    slot=rpc('slot')
    ns=slot['namespace']
    names=slot['names']
    policies,current,pods,jobs={},{},{},[]
    done=threading.Event()
    ppath='/api/v1/namespaces/'+ns+'/pods'
    crd='/apis/aiops.imperium.io/v1alpha1/namespaces/'
    dpath=crd+ns+'/aiplacementdecisions'
    paths={'pod':ppath,'policy':crd+ns+'/runtimesecuritypolicies','report':crd+'aiops-system/runtimeplacementevidences'}
    emit('pilot',boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),utc=time.time_ns())
    with cf.ThreadPoolExecutor(4) as pool, cf.ThreadPoolExecutor(3) as watching, cf.ThreadPoolExecutor(8) as clients:
        try:
            watchers=[]
            for kind,path in paths.items():
                e=threading.Event()
                watchers.append(watching.submit(watch,kind,path,e))
                for _ in range(80):
                    health()
                    if e.wait(.1):break
                else:raise TimeoutError('watch open')
            ids={}
            for i in range(0,len(names),8):
                batch=list(names)[i:i+8]
                ids.update(dict(zip(batch,clients.map(create,batch))))
                docs=rpc('sign',items=[[n,ids[n],1] for n in batch])
                # Only pre-load grants. Separate consecutive ledger updates
                # before the workload is armed. Never resubmit a rejection.
                for n,obj in zip(batch,docs):
                    apply(n,1,obj)
                    time.sleep(.125)
                    # The API response alone does not establish that the
                    # controller has finished persisting the previous grant.
                    deadline=mono()+15*N
                    while True:
                        health()
                        state=current.get(n,{}).get('status',{})
                        if state.get('verificationStatus')=='Verified' and state.get('decision')=='active':
                            break
                        if state.get('decision')=='rejected' or mono()>=deadline:
                            raise RuntimeError('initial grant not verified '+n)
                        time.sleep(.01)
                health()
            until=mono()+240*N
            while True:
                health()
                missing=[n for n in names if n not in current or not active(current[n]) or not ready(pods.get(n,{}))]
                if not missing:break
                if mono()>=until:raise TimeoutError('not active '+str(len(missing)))
                emit('waiting',count=len(missing),name=missing[0])
                time.sleep(2)
            rate=slot['updates']
            count=round(rate*slot['duration_s'])
            changes=[]
            for i in range(count):
                n=list(names)[i%len(names)]
                changes.append([n,ids[n],2+i//len(names)])
            docs=[]
            for i in range(0,count,80):docs.extend(rpc('sign',items=changes[i:i+80]))
            rpc('ready')
            start=mono()+(slot['warmup_s']+18)*N
            emit('schedule',start_ns=start,duration_s=slot['duration_s'],updates=rate)
            rpc('arm',start_ns=start)
            assert mono()<start-slot['warmup_s']*N
            finish=start+slot['duration_s']*N
            # Do not reuse the creation pool's idle HTTPS sessions after warm-up.
            # The maximum offered update rate is 10/s. Keep one connection for
            # low rates and assign independent workers only for sustained rates.
            pending=[]
            with cf.ThreadPoolExecutor(1 if rate<=1 else 4) as updates:
                for i,((n,uid,v),obj) in enumerate(zip(changes,docs)):
                    wait(start+int(i*N/rate))
                    health()
                    if mono()>=finish:break
                    pending.append(updates.submit(apply,n,v,obj))
                for f in pending:f.result()
            wait(finish+10*N)
            health()
            emit('end',finish=finish,utc=time.time_ns())
        finally:
            done.set()
        for f in watchers:f.result()
        for f in jobs:f.result()
    emit('closed',verdicts=len(jobs))
if __name__=='__main__':run()
