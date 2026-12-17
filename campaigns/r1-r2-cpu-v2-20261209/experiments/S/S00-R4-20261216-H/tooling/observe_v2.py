import os,time,threading,hashlib
from run import kub,pipe,PILOT,CP,write,json,sp
from arm_scope import commit
from pathlib import Path
from sc09_source import KEY
from audit_reader_v2 import read_event as decode
from audit_setup import actor,hostdir
from observer_link import Gate,plans_command,api_command
clock=time.monotonic_ns
def emit(p,row):
    with p.open('a') as f:
        print(json.dumps(row,sort_keys=True),file=f,flush=True)
        os.fsync(f.fileno())
def view(obj):
    m=obj['metadata']
    k=m.get('annotations',{}).get(KEY)
    return dict(metadata=dict(name=m['name'],namespace=m['namespace'],uid=m['uid'],resourceVersion=m['resourceVersion'],
        annotations={KEY:k} if k else {}))
class Capture:
    def __init__(self,d,agent):
        self.d=d; self.name=d.name; self.ns='run-'+d.name
        self.agent=agent;self.events=[];self.fail=[];self.proc=[];self.threads=[]
        self.latest=None; self.meta=None;self.client=None
        self.private=Path(os.environ['R'])/'vault'
        self.gate=Gate(['plans','api'])
    def open(self):
        for kind,host,cmd in [('plans',PILOT,plans_command('./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign -n runtime-guard-agent-system logs -f daemonset/runtime-guard-agent-a --since=4s')),
            ('api',CP,api_command(hostdir))]:
            p=pipe(host,cmd);self.proc.append(p)
            t=threading.Thread(target=self.read,args=(kind,p),daemon=True);t.start();self.threads.append(t)
        self.gate.wait()
        time.sleep(1)
        assert all(p.poll() is None for p in self.proc)
    def read(self,kind,p):
        try:
            for raw in iter(p.stdout.readline,b''):
                at=clock()
                if self.gate.feed(kind,raw):continue
                if kind=='plans':
                    if self.name.encode() not in raw and not (self.meta and self.meta['uid'].encode() in raw):continue
                    if b'startup plan' in raw or b'startup resolved' in raw or b'mark policy enforcement ready' in raw:
                        emit(self.d/'plan-stream.jsonl',dict(observer_ns=at,line=raw.decode().strip()))
                    continue
                if self.name.encode() not in raw:continue
                with (self.private/(self.name+'.audit')).open('ab') as b:b.write(raw)
                assert self.meta
                ctx=dict(name=self.name,uid=self.meta['uid'],agent_uid=self.agent['uid'],principal=actor)
                e=decode(raw,ctx,at)
                emit(self.d/'update-evidence.jsonl',e);self.events.append(e)
                if e['code']==409 or (self.latest and e['code']==200):
                    if e['code']==409:
                        self.latest=e
                        if json.loads((self.d/'request.json').read_bytes())['mode']=='retry' and self.client and self.client.poll() is None:
                            try:
                                self.client.stdin.write(json.dumps({'Stop':ctx['uid']}).encode()+b'\n')
                                self.client.stdin.flush()
                            except (OSError,ValueError):pass
                    po=view(json.loads(kub('-n '+self.ns+' get pod '+self.name+' -ojson')))
                    stamp=clock()
                    emit(self.d/'reads.jsonl',dict(observer_ns=stamp,audit_id=e['audit_id'],pod=po))
                    if e['code']==200:
                        pol=json.loads(kub('-n '+self.ns+' get runtimesecuritypolicy '+self.name+' -ojson'))
                        emit(self.d/'policy-reads.jsonl',dict(observer_ns=clock(),audit_id=e['audit_id'],policy=pol))
                        self.latest=None
        except Exception as ex:
            self.fail.append(type(ex).__name__+': '+str(ex)[:90])
    def close(self):
        ok=all(p.poll() is None for p in self.proc)
        for p in self.proc:
            p.terminate()
            try:p.wait(2)
            except sp.TimeoutExpired:p.kill()
        for t in self.threads:t.join(4)
        src=self.private/(self.name+'.audit')
        commit(self.d/'observer.json',dict(ended_ns=clock(),connected=ok,errors=self.fail,
            raw_sha256=hashlib.sha256(src.read_bytes()).hexdigest() if src.exists() else None))
