import binding
"""One concurrent S8 series, on the pilot. The orchestrator sends the series description on the first stdin line,
then answers numbered requests. Every Pod has its own thread and its own directory with the same files and the same
checks as the sequential pilot; the receiver, the clock anchors, the Pod watch and the map reads are shared.
No issuer key ever enters this process."""
import base64,hashlib,json,os,signal,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import probe_private_clocks as clocks

base=Path(__file__).resolve().parent
worker='runtimeguard-worker-a'
host='10.44.1.20'
pilot=clocks.PILOT
KUBE=['./bin/kubectl','--kubeconfig=.kube/runtimeguard-campaign']
k=KUBE+['--request-timeout=15s']
mono=time.monotonic_ns
os.umask(0o077)
stopped=threading.Event()
spawn=threading.Semaphore(8)
images=json.loads((base/'images.json').read_text())
DELAY_ANNOTATION='experiment.article2.io/inject-ready-delay-ms'

class Channel:
    def __init__(self):
        self.lock=threading.Lock();self.n=0;self.table={}
    def call(self,op,**params):
        ev=threading.Event()
        with self.lock:
            rid=self.n;self.n+=1;self.table[rid]=[ev,None]
            sys.stdout.write(json.dumps(dict(rid=rid,op=op,**params),separators=(',',':'))+'\n');sys.stdout.flush()
        if not ev.wait(110):raise RuntimeError('external control '+op+' timed out')
        ok,value=self.table.pop(rid)[1]
        if not ok:raise RuntimeError('external control '+op)
        return value
    def reader(self):
        for line in sys.stdin:
            m=json.loads(line)
            item=self.table.get(m['rid'])
            if item:
                item[1]=(m['ok'],m.get('value'));item[0].set()
chan=Channel()

def filter_maps(m,leaf):
    """Keep the rows of this Pod's application cgroup. The global before and after snapshots prove the maps were clean."""
    d=m['data']
    pick=lambda rows:[r for r in rows if r.get('formatted',{}).get('key',{}).get('cgroup_id')==leaf]
    out={x:y for x,y in m.items() if x!='data'}
    out['data']=dict(exec_rules=pick(d['exec_rules']),file_rules=pick(d['file_rules']),net_rules=pick(d['net_rules']),
                     configs={str(leaf):d['configs'][str(leaf)]} if str(leaf) in d['configs'] else {})
    out['filtered_to_leaf']=leaf
    return out

class Batcher:
    """Many Pods, one map read."""
    def __init__(self):
        self.lock=threading.Lock();self.pending=[];self.wake=threading.Event()
    def request(self,uid,cid,trial):
        item=dict(uid=uid,cid=cid,trial=trial,ev=threading.Event(),result=None)
        with self.lock:self.pending.append(item)
        self.wake.set()
        if not item['ev'].wait(60):raise RuntimeError('map read timed out')
        if isinstance(item['result'],BaseException):raise item['result']
        return item['result']
    def run(self):
        while not stopped.is_set():
            self.wake.wait(0.25)
            with self.lock:
                if not self.pending:
                    self.wake.clear();continue
            time.sleep(0.03)
            with self.lock:
                items=self.pending;self.pending=[];self.wake.clear()
            try:
                answer=chan.call('active_batch',items=[[i['uid'],i['cid'],i['trial']] for i in items])
                for i in items:
                    got=answer['items'][i['uid']]
                    if 'before' in got and got['before']:
                        got=dict(got,maps=filter_maps(answer['maps'],got['before']['leaf']))
                    i['result']=got
            except BaseException as e:
                for i in items:i['result']=e
            for i in items:i['ev'].set()
batcher=Batcher()

class Pods:
    """One watch on the worker's Pods instead of a kubectl read per Pod every 100 ms."""
    def __init__(self):
        self.cache={};self.proc=None
    def start(self):
        self.proc=sp.Popen(KUBE+['get','pods','-A','--field-selector','spec.nodeName='+worker,'-w','--output-watch-events','-ojson'],stdout=sp.PIPE,stderr=sp.DEVNULL)
        threading.Thread(target=self.read,daemon=True).start()
    def read(self):
        dec=json.JSONDecoder();buf=''
        fd=self.proc.stdout
        while True:
            chunk=os.read(fd.fileno(),1<<20)
            if not chunk:break
            buf+=chunk.decode()
            while True:
                buf=buf.lstrip()
                if not buf:break
                try:obj,end=dec.raw_decode(buf)
                except ValueError:break
                buf=buf[end:]
                o=obj.get('object',{})
                if o.get('kind')=='Pod':
                    key=(o['metadata']['namespace'],o['metadata']['name'])
                    if obj['type']=='DELETED':self.cache.pop(key,None)
                    else:self.cache[key]=o
    def alive(self):return self.proc is not None and self.proc.poll() is None
pods=Pods()

class Trial:
    def __init__(self,spec):
        self.name=spec['name'];self.ns='run-'+self.name;self.trial=spec['trial'];self.arm=spec['arm'];self.case=spec['case']
        self.delay=int(spec['delay_ms']);self.index=spec['index']
        self.out=base/self.name;self.out.mkdir(mode=0o700)
        self.error=None;self.cache={}
    def put(self,file,data):
        if not isinstance(data,bytes):data=json.dumps(data,indent=2).encode()+b'\n'
        (self.out/file).write_bytes(data)
    def record(self,file,**data):
        with (self.out/file).open('a') as f:f.write(json.dumps(data,separators=(',',':'))+'\n')
    def kub(self,*args,body=None):
        with spawn:
            before=mono()
            p=sp.run(k+list(args),input=body,capture_output=True,timeout=40)
            self.record('api.jsonl',cmd=args[:3],start=before,end=mono(),rc=p.returncode)
        if p.returncode:
            (base/(self.name+'.diagnostic')).write_bytes(p.stderr)
            raise RuntimeError('kubectl '+str(args[:3]))
        return p.stdout
    def get(self,kind):return json.loads(self.kub('-n',self.ns,'get',kind,self.name,'-ojson'))
    def pod_object(self):
        obj=pods.cache.get((self.ns,self.name))
        return obj if obj is not None else self.get('pod')
    def decision(self,label):
        d=self.get('aiplacementdecision')
        annotation=d['metadata'].get('annotations',{}).get('ai.sovereign.io/placement-token','')
        assert annotation
        d['token_sha256']=hashlib.sha256(annotation.encode()).hexdigest()
        d['metadata'].pop('annotations',None);d['metadata'].pop('managedFields',None)
        self.put('D-'+label+'.json',d)
        return d
    def pod_info(self,label):
        p=self.pod_object();c=p['status']['containerStatuses'][0]
        info=dict(uid=p['metadata']['uid'],node=p['spec']['nodeName'],container=c['containerID'],image=c['imageID'],running='running' in c['state'],restarts=c['restartCount'])
        self.put('pod-'+label+'.json',info)
        return info
    def rows(self,file):
        # Incremental: only complete lines, each parsed once.
        offset,parsed=self.cache.setdefault(file,[0,[]])
        path=self.out/file
        if path.exists():
            with path.open('rb') as f:
                f.seek(offset);data=f.read()
            end=data.rfind(b'\n')
            if end>=0:
                parsed.extend(json.loads(x) for x in data[:end+1].splitlines())
                self.cache[file][0]=offset+end+1
        return parsed
    def objects(self,kind):return [x['object'] for x in self.rows(kind+'.jsonl') if 'object' in x]
    def current(self):
        p=self.objects('policy');return p[-1] if p else {}
    def signed(self,generation,after=0):
        return [o for o in self.objects('evidence') if o.get('status',{}).get('signature',{}).get('signature')
                and o['status'].get('policyGeneration')==generation and o['status'].get('evidenceSequence',0)>after]
    def appraise(self,obj,p,label):
        received=time.time_ns()
        msg=sp.check_output(['sudo','-n','-u','nobody','--','python3','-B',base/'isolated.py'],input=json.dumps([obj,p]).encode(),timeout=20)
        report=json.loads(msg)
        self.record('verdicts.jsonl',received_utc_ns=received,label=label,seq=obj['status']['evidenceSequence'],rv=obj['metadata']['resourceVersion'],
                    policy_rv=p['metadata']['resourceVersion'],**report)
        return report['verdict']
    def wait(self,fn,limit=20):
        end=time.monotonic()+limit
        while time.monotonic()<end:
            result=fn()
            if result:return result
            time.sleep(0.12)
        raise RuntimeError('timeout '+fn.__name__)

    def prepare(self,portinfo,stack):
        self.put('setup.json',dict(name=self.name,case=self.case,arm=self.arm,trial=self.trial,
            boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),worker_boot=portinfo['boot'],start=mono(),utc=time.time_ns()))
        self.kub('create','namespace',self.ns)
        fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=self.name,namespace=self.ns),
            spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
            terminationGracePeriodSeconds=1,activeDeadlineSeconds=155,
            containers=[dict(name='probe',image=images['common-probe'],imagePullPolicy='Never',command=['/probe'],
            env=[dict(name='GODEBUG',value='asyncpreemptoff=1'),dict(name='RG_S_TRIAL',value=self.trial),dict(name='RG_S_PILOT',value=pilot)])]))
        if self.delay:fixture['metadata']['annotations']={DELAY_ANNOTATION:str(self.delay)}
        if self.arm=='revision':fixture['spec']['runtimeClassName']='rgstartup'
        assert self.case=='S1'
        from namespace_ready import ready as namespace_ready
        self.put('namespace-ready.json',namespace_ready(self.kub,self.ns,False))
        self.put('fixture.json',fixture)
        self.fixture=fixture
        ctx=self.kub('config','current-context').decode().strip()
        for resource,namespace in [('policy',self.ns),('evidence','aiops-system')]:
            path=self.out/(resource+'.jsonl')
            with spawn:
                collector=sp.Popen([base/'collect-evidence','--kubeconfig','.kube/runtimeguard-campaign','--context',ctx,
                    '--namespace',namespace,'--resource',resource,'--name',self.name,'--duration','190s','--out',path],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            self.collectors.append(collector)
            self.wait(lambda p=path:p.exists() and b'WATCH_OPEN' in p.read_bytes(),20)

    def collect(self,portinfo):
        name,ns=self.name,self.ns
        port=32182
        initial=json.loads(self.kub('create','-f','-','-ojson',body=json.dumps(self.fixture).encode()))['metadata']
        self.put('initial.json',initial)
        issued=chan.call('issue',name=name,uid=initial['uid'],port=port)
        self.kub('create','-f','-',body=base64.b64decode(issued['raw']))
        self.kub('-n',ns,'patch','aiplacementdecision',name,'--subresource=status','--type=merge','-p','{"status":{"decision":"allow"}}')
        d=self.decision('before')
        target=dict(name=name,namespace=ns)
        binding.need(d['status']['decision']=='allow' and d['token_sha256']==issued['token_sha256'] and d['spec']['targetRef']==target,'admission')
        expected=dict(uid=initial['uid'],node=worker,boot=portinfo['boot'],trial=self.trial,launcher=False,
            image=images['common-probe'],target=target,decision=issued['decision'],decision_id=issued['decision_id'])
        first=None;floor=None;good=None
        limit=time.monotonic()+45
        while time.monotonic()<limit:
            p=self.current()
            events=self.objects('evidence')
            entry=dict(mono=mono(),p_rv=p.get('metadata',{}).get('resourceVersion'),t_rv=events[-1]['metadata']['resourceVersion'] if events else None)
            try:
                live=self.pod_object()
                entry['phase']=live['status']['phase']
                if live['status']['phase'] in ('Succeeded','Failed'):
                    self.record('candidates.jsonl',**entry,reason='app_ended');break
                cid=binding.identity(live,expected)
                entry['cid']=cid
                binding.need(p,'policy_not_ready')
                if first is None:expected.update(generation=p['metadata']['generation'],policy=p['spec']['derivation']['policyHash'])
                snap=batcher.request(expected['uid'],cid,self.trial)
                entry['snapshot']=snap
                binding.need(snap.get('before') and snap.get('after'),'missing_live_leaf')
                before,after=snap['before'],snap['after']
                binding.continuity(before,after,expected,cid)
                leaf=before['leaf']
                binding.policy(p,expected,leaf)
                binding.maps(snap['maps'],p,leaf,expected['boot'])
                net=p['spec']['networkEgress']
                binding.need(set(net['allowedCIDRs'])==set(issued['cidrs']) and p['spec']['exec']==dict(defaultAction='allow') and
                    p['spec']['fileAccess']==dict(defaultAction='allow',allowedPathPrefixes=['/dev/null']) and
                    p['spec']['deviceAccess']==dict(defaultAction='deny'),'derive_D_fixture')
                if first is None:
                    first=before
                    floor=max([t['status']['evidenceSequence'] for t in self.signed(expected['generation'])]+[0])
                    self.put('P-before.json',p)
                    self.record('candidates.jsonl',**entry,reason='first_live_sample',sequence_floor=floor)
                    continue
                binding.continuity(first,after,expected,cid)
                # Enforcement readiness is required before any capture is accepted, not before the first live sample.
                binding.need(self.ready(p)=='True','policy_not_ready')
                good=dict(p=p,maps=snap['maps'],before=before,after=after,leaf=leaf,first=first,floor=floor,expected=dict(expected))
                reports=self.signed(expected['generation'],floor)
                binding.need(reports,'waiting_for_new_signed_report')
                # The loop of a concurrent series is slower than a sequential one, so the newest report may postdate the
                # map read. Take the newest report whose heartbeat bin lies inside the observed interval (same rule).
                obj=None;refusal=None
                for candidate in reversed(reports):
                    try:
                        binding.proof(candidate,p,expected,True,floor,first['utc'],after['utc']);obj=candidate;break
                    except ValueError as error:refusal=error
                if obj is None:raise refusal
                entry['candidate_rv']=obj['metadata']['resourceVersion']
                binding.need(not obj['status'].get('dropCount',0) and not obj['status'].get('eventsDroppedSinceLastEvidence',0),'reported_loss')
                binding.proof(obj,p,expected,True,floor,first['utc'],after['utc'])
                verdict=self.appraise(obj,p,'application')
                binding.proof(obj,p,expected,verdict.get('valid') is True,floor,first['utc'],after['utc'])
                current_p=self.current()
                binding.policy(current_p,expected,leaf)
                binding.need(current_p['metadata']['uid']==p['metadata']['uid'],'policy_replaced')
                binding.need(binding.identity(self.pod_object(),expected)==cid,'container_changed')
                final_d=self.decision('final')
                binding.need(final_d['token_sha256']==issued['token_sha256'] and final_d['status']['decision']=='allow' and
                    final_d['metadata']['uid']==d['metadata']['uid'] and time.time()<issued['expires'],'decision_changed')
                self.put('P-active.json',p);self.put('T-active.json',obj);self.put('maps-active.json',snap['maps'])
                self.put('identity.json',dict(expected=expected,first=first,before=before,after=after,floor=floor))
                self.record('candidates.jsonl',**entry,reason='eligible_capture')
                break
            except (ValueError,KeyError,StopIteration) as error:
                self.record('candidates.jsonl',**entry,reason=str(error)[:100])
            time.sleep(.10)
        if not (self.out/'identity.json').exists() and good:
            # The application ended before a signed report was bracketed. The latest live sample, checked against the policy and
            # the kernel maps while the application ran, still binds this start; it is recorded as unattested.
            try:
                current_p=self.current()
                binding.need(current_p['metadata']['uid']==good['p']['metadata']['uid'] and
                    current_p['metadata']['generation']==good['expected']['generation'],'policy_replaced')
                final_d=self.decision('final')
                binding.need(final_d['token_sha256']==issued['token_sha256'] and final_d['status']['decision']=='allow' and
                    final_d['metadata']['uid']==d['metadata']['uid'] and time.time()<issued['expires'],'decision_changed')
                self.put('P-active.json',good['p']);self.put('maps-active.json',good['maps'])
                self.put('identity.json',dict(expected=good['expected'],first=good['first'],before=good['before'],after=good['after'],floor=good['floor']))
                self.record('candidates.jsonl',mono=mono(),reason='live_sample_without_signed_report')
            except (ValueError,KeyError,StopIteration) as error:
                self.record('candidates.jsonl',mono=mono(),reason='fallback_refused:'+str(error)[:80])
        self.put('collection.json',dict(selected=(self.out/'identity.json').exists(),attested=(self.out/'T-active.json').exists(),end_ns=mono()))
        def finished():
            obj=self.get('pod')
            return obj if obj['status']['phase'] in ['Succeeded','Failed'] else None
        final=self.wait(finished,60)
        self.put('pod.json',final['status'])
        self.put('probe.jsonl',self.kub('-n',ns,'logs',name,'-c','probe'))
    @staticmethod
    def ready(p):
        return next((x['status'] for x in p.get('status',{}).get('conditions',[]) if x['type']=='EnforcementReady'
                     and x.get('observedGeneration')==p['metadata']['generation']),None)

class Gate:
    """All Pods are created together once every Pod that can be prepared has been prepared."""
    def __init__(self,n):
        self.n=n;self.arrived=0;self.cond=threading.Condition();self.release_mono=None
    def arrive(self,wait=True,limit=150):
        with self.cond:
            self.arrived+=1
            if self.arrived>=self.n:
                self.release_mono=mono();self.cond.notify_all()
            elif wait:
                end=time.monotonic()+limit
                while self.release_mono is None and time.monotonic()<end:self.cond.wait(1)
        return self.release_mono

def thread_main(t,portinfo,gate):
    arrived=False
    try:
        import contextlib
        t.collectors=[]
        t.prepare(portinfo,None)
        arrived=True
        released=gate.arrive()
        t.put('release.json',dict(released_mono=released,thread_start=mono()))
        if released is None:raise RuntimeError('series gate not released')
        t.collect(portinfo)
    except BaseException as e:
        t.error=type(e).__name__
        t.put('error.json',dict(type=type(e).__name__,message=str(e)[:300],mono=mono(),stage='created' if (t.out/'initial.json').exists() else 'prepare'))
        if not arrived:gate.arrive(wait=False)
    finally:
        for c in getattr(t,'collectors',[]):
            if c.poll() is None:c.send_signal(signal.SIGTERM)
        for c in getattr(t,'collectors',[]):
            try:c.wait(timeout=8)
            except sp.TimeoutExpired:c.kill()

def main():
    spec=json.loads(sys.stdin.readline())
    threading.Thread(target=chan.reader,daemon=True).start()
    sdir=base/spec['series'];sdir.mkdir(mode=0o700)
    trials=[Trial(t) for t in spec['trials']]
    portinfo=chan.call('clock',seconds=spec['clock_seconds'])
    receivers=[]
    for i in range(spec['receivers']):
        p=sp.Popen([sys.executable,'-Bu',str(base/'series_receiver.py'),str(sdir/f'receiver-{i}.jsonl'),
            json.dumps(dict(names=[t.name for t in trials],trials=[t.trial for t in trials],ports=[32181,32182],address=pilot))],stdout=sp.PIPE,text=True)
        assert p.stdout.readline().strip()=='READY'
        receivers.append(p)
    syncer=sp.Popen([sys.executable,'-Bu',str(base/'series_sync.py'),host,str(portinfo['port']),portinfo['nonce'],str(sdir/'anchors.jsonl'),str(spec['anchor_cadence_s'])],stdout=sp.PIPE,text=True)
    assert syncer.stdout.readline().strip()=='READY'
    pods.start()
    threading.Thread(target=batcher.run,daemon=True).start()
    time.sleep(2.0)
    assert pods.alive()
    (sdir/'setup.json').write_text(json.dumps(dict(series=spec['series'],trials=len(trials),worker_boot=portinfo['boot'],
        pilot_boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),start=mono(),utc=time.time_ns()),indent=2)+'\n')
    chan.call('controls',phase='before')
    gate=Gate(len(trials))
    threads=[threading.Thread(target=thread_main,args=(t,portinfo,gate)) for t in trials]
    for th in threads:th.start()
    for th in threads:th.join(spec['limit_s'])
    (sdir/'gate.json').write_text(json.dumps(dict(released_mono=gate.release_mono,arrived=gate.arrived,trials=len(trials),failed=[t.name for t in trials if t.error]),indent=2)+'\n')
    chan.call('controls',phase='after')
    time.sleep(.5)
    alive=all(r.poll() is None for r in receivers) and syncer.poll() is None and pods.alive()
    for t in trials:
        t.put('end.json',dict(mono=mono(),utc=time.time_ns(),alive=alive))
    stopped.set()
    for r in receivers:r.send_signal(signal.SIGTERM)
    for r in receivers:
        try:r.wait(timeout=8)
        except sp.TimeoutExpired:r.kill()
    pods.proc.terminate()
    syncer.send_signal(signal.SIGTERM)
    try:syncer.wait(timeout=8)
    except sp.TimeoutExpired:syncer.kill()
    sys.stdout.write(json.dumps(dict(rid=-1,op='done'))+'\n');sys.stdout.flush()
if __name__=='__main__':main()
