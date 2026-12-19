"""A3 pilot. Only the controlling process supplies signed manifests."""
import base64
import concurrent.futures as cf
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import zlib

BASE = Path(__file__).resolve().parent
NS = 10**9
POLL_NS = NS // 2
NODE = "runtimeguard-worker-a"
mono = time.monotonic_ns
output_lock = threading.Lock()
forbidden = ("placement-token", "PRIVATE KEY", "privateKeyHex", "Bearer ",
             "client-key-data", "PRIVATE_KEY_HEX", "AGENT_SIGNING_KEY_HEX")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def emit(kind, **row):
    row.setdefault("mono_ns", mono())
    msg = json.dumps(dict(kind=kind, **row), separators=(",", ":"), allow_nan=False)
    check(not any(k in msg for k in forbidden), "private field in journal")
    if len(msg) > 1200:
        msg = "Z" + base64.b64encode(zlib.compress(msg.encode(), 2)).decode()
    with output_lock:
        print(msg, flush=True)


def rpc(op, **row):
    emit("request", op=op, **row)
    return json.loads(sys.stdin.readline())


def setup():
    command = ["./bin/kubectl", "--kubeconfig=.kube/runtimeguard-campaign",
               "config", "view", "--raw", "--minify", "-ojson"]
    cfg = json.loads(sp.run(command, capture_output=True, check=True, timeout=15).stdout)
    user = cfg["users"][0]["user"]
    cluster = cfg["clusters"][0]["cluster"]
    host, _, port = cluster["server"].split("://")[1].partition(":")
    ctx = ssl.create_default_context(cadata=base64.b64decode(cluster["certificate-authority-data"]).decode())
    with tempfile.TemporaryDirectory() as d:
        for x, y in (("cert", "certificate"), ("key", "key")):
            Path(d, x).write_bytes(base64.b64decode(user["client-" + y + "-data"]))
        ctx.load_cert_chain(d + "/cert", d + "/key")
    return lambda: http.client.HTTPSConnection(host, int(port or 443), context=ctx, timeout=20)



def manifest(slot,name):
    ns=slot['namespace']
    args=['--policy-name='+name,'--policy-namespace='+ns,'--poll-interval=100ms',
          '--timeout=150s','--hold=0s','--ready-file=/shared/ready']
    env=[dict(name='POD_UID',valueFrom=dict(fieldRef=dict(fieldPath='metadata.uid')))]
    cert=dict(configMap=dict(name='kube-root-ca.crt',items=[dict(key='ca.crt',path='ca.crt')]))
    identity=dict(serviceAccountToken=dict(path='token',expirationSeconds=3600))
    store=dict(name='shared',mountPath='/shared')
    mounts=[store,dict(name='credentials',mountPath='/var/run/secrets/kubernetes.io/serviceaccount',readOnly=True)]
    launcher=dict(name='launcher',image=slot['launcher'],imagePullPolicy='Never',env=env,
        command=['/runtime-guard-launcher'],args=args,volumeMounts=mounts)
    workload=dict(name='workload',image=slot['workload'],imagePullPolicy='Never',
        command=['/bin/sh','-c','test -s /shared/ready && exec /bin/sleep 1200'],volumeMounts=[store])
    return dict(apiVersion='v1',kind='Pod',metadata=dict(namespace=ns,name=name,labels={'experiment':'a3','series':slot['id']}),
        spec=dict(nodeSelector={'kubernetes.io/hostname':NODE},restartPolicy='Never',terminationGracePeriodSeconds=1,
            automountServiceAccountToken=False,activeDeadlineSeconds=700,
            volumes=[dict(name='shared',emptyDir={}),dict(name='credentials',projected=dict(sources=[identity,cert]))],
            initContainers=[launcher],containers=[workload]))

def selected(obj):
    m=obj['metadata']
    return {k:m[k] for k in ('name','namespace','uid','creationTimestamp','generation','resourceVersion') if k in m}

def record_pod(obj):
    st=obj.get('status',{})
    return dict(metadata=selected(obj),node=obj['spec'].get('nodeName'),
        status={k:st.get(k) for k in ('phase','initContainerStatuses','containerStatuses','startTime','conditions')})

class Series:
    def __init__(self,slot):
        self.slot=slot
        self.names=slot['names']
        self.local=threading.local()
        self.connect=setup()
        self.pods='/api/v1/namespaces/'+slot['namespace']+'/pods'
        api='/apis/aiops.imperium.io/v1alpha1/namespaces/'+slot['namespace']
        self.decisions=api+'/aiplacementdecisions'
        self.policies=api+'/runtimesecuritypolicies'
        self.barrier=threading.Barrier(len(self.names),timeout=45)
    def call(self,op,path,body=None,log=False):
        if not hasattr(self.local,'conn'):
            self.local.conn=self.connect()
        c=self.local.conn
        ct='application/merge-patch+json' if op=='PATCH' else 'application/json'
        c.request(op,path,body=json.dumps(body).encode() if body is not None else None,
                  headers={'Content-Type':ct,'Accept':'*/*' if log else 'application/json'})
        r=c.getresponse()
        data=r.read()
        if log:return r.status,data
        if r.status not in (200,201,202):
            emit('api_error',method=op,path=path,status=r.status,reason=json.loads(data).get('reason'))
            raise RuntimeError('API returned error')
        return json.loads(data)
    def launch(self,name):
        self.local.conn=self.connect()
        self.local.conn.connect()
        spec=manifest(self.slot,name)
        self.barrier.wait()
        begin=mono()
        obj=self.call('POST',self.pods,spec)
        t=mono()
        m=selected(obj)
        emit('created',name=name,uid=m['uid'],begin_ns=begin,mono_ns=t,metadata=m,
             init=obj['spec']['initContainers'][0],spec_sha256=hashlib.sha256(json.dumps(spec,sort_keys=True).encode()).hexdigest())
        return name,m['uid']
    def bind(self,item):
        name=item['metadata']['name']
        check(item['metadata']['namespace']==self.slot['namespace'] and name in self.names,'decision target')
        tok=item['metadata']['annotations']['ai.sovereign.io/placement-token']
        begin=mono()
        created=self.call('POST',self.decisions,item)
        t=mono()
        ack=self.call('PATCH',self.decisions+'/'+name+'/status',dict(status=dict(decision='allow')))
        emit('bound',name=name,begin_ns=begin,created_ns=t,metadata=selected(ack),status=ack.get('status',{}).get('decision'),
             token_sha256=hashlib.sha256(tok.encode()).hexdigest())
    def logs(self,name):
        for i in range(1,6):
            start=mono()
            try:
                status,body=self.call('GET',self.pods+'/'+name+'/log?container=launcher',log=True)
                emit('log',name=name,read=i,begin_ns=start,status=status,bytes_b64=base64.b64encode(body).decode())
                if status==200:
                    for v in body.splitlines():
                        if v.startswith(b'{'):
                            try:record=json.loads(v)
                            except ValueError:continue
                            if record.get('policy_name')==name:return
            except Exception as e:
                emit('log_error',name=name,read=i,begin_ns=start,reason=type(e).__name__)
                self.local.conn.close()
            time.sleep(i*.25)
    def run(self):
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        emit('start',boot=boot,series=self.slot['id'],clock='CLOCK_MONOTONIC')
        with cf.ThreadPoolExecutor(len(self.names)) as pool:
            created=dict(pool.map(self.launch,self.names))
            emit('submitted',count=len(created))
            until=mono()+60*NS
            while True:
                listing=self.call('GET',self.pods)
                nodes={p['metadata']['name']:p['spec'].get('nodeName') for p in listing['items']}
                check(created=={p['metadata']['name']:p['metadata']['uid'] for p in listing['items']},'UID mismatch')
                emit('scheduled',nodes=nodes,rv=listing['metadata']['resourceVersion'])
                if set(nodes.values())=={NODE}:break
                check(mono()<until,'scheduler timeout')
                time.sleep(.15)
            signed=rpc('sign',items=created)
            check(len(signed)==len(created),'incorrect number of decisions')
            list(pool.map(self.bind,signed))
            until=mono()+210*NS
            while True:
                listing=self.call('GET',self.pods)
                records=[record_pod(p) for p in listing['items']]
                states={p['metadata']['name']:p['status']['phase'] for p in records}
                emit('poll',states=states,rv=listing['metadata']['resourceVersion'])
                if len(states)==len(created) and set(states.values())<= {'Running','Failed','Succeeded'}:break
                if mono()>until:break
                time.sleep(.8)
            emit('observed',pods=records)
            list(pool.map(self.logs,self.names))
        for kind,path in [('policies',self.policies),('decisions',self.decisions)]:
            data=self.call('GET',path)
            for obj in data['items']:
                emit(kind,metadata=selected(obj),spec=obj['spec'],status=obj.get('status',{}))
            emit('list',resource=kind,rv=data['metadata']['resourceVersion'],count=len(data['items']))
        emit('final',pods=[record_pod(p) for p in self.call('GET',self.pods)['items']])
        emit('closed',series=self.slot['id'],boot=boot)

if __name__=='__main__':
    try:Series(rpc('slot')).run()
    except Exception as exc:
        import traceback
        emit('error',exception=type(exc).__name__,location=traceback.extract_tb(exc.__traceback__)[-1].lineno)
        raise

