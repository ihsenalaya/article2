"""Capture the exact responses outside the Pods. Never retry a reserved run."""
from lab import *
from common import EXPECTED
def save(p,raw):
    with p.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
def execute(out):
    lock()
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    save(out/'reserved.json',canon({'cluster':name,'mode':'KIND_CPU_FIXTURES','start':time.time_ns()}))
    for f in ('image.json','pods.json','batches.json'):
        save(out/f,Path(f).read_bytes())
    # Restrict the session to this local, already-owned context.
    pre=['kubectl','--kubeconfig',str(cfg),'--context',context,'-n',ns,'exec','work','--','python','-Bu','client.py']
    with (out/'work.jsonl').open('xb') as log:
        proc=sp.run(pre,stdout=log,stderr=sp.PIPE,timeout=1100)
        log.flush();os.fsync(log.fileno())
    if proc.returncode:
        save(Path('client-'+str(time.time_ns())+'.err'),proc.stderr)
        raise ValueError('client interrupted, private diagnostic retained')
    # A new Pod with the same name must not receive a key under the old identity.
    history=[]
    for rep in range(10):
        old=json.loads(k('get','pod','work','-ojson'))['metadata']['uid']
        packet=json.loads(k('exec','work','--','python','-c',"""from client import *
import client as active
tk,b=create('recreate')
q=rpc('kbs','ask',dict(session=b['s']['session'],lot=1,identity=ID))
t=dict(session=b['s']['session'],uid=ID['uid'],node=ID['node'],cgroup=ID['cgroup'],generation=1,recipient=pub(active.recipient),d_hash=digest(b['d']),p_hash=digest(b['p']),fixture_hash=digest(b['fixture']),lot=1,nonce=q['nonce'],sequence=1,heartbeat=stamp(),state='COMPLIANT')
echo(dict(session=q['session'],bundle=b,t=t,t_sig=sign_ec(tk,t),query=q,pop=b64(active.recipient.sign(canon(q),pss(),hashes.SHA256()))))""").splitlines()[-1])
        from common import load,raw,pss,hashes,verify_ec
        load(packet['bundle']['s']['recipient']).verify(raw(packet['pop']),canon(packet['query']),pss(),hashes.SHA256())
        verify_ec(packet['bundle']['s']['t_pub'],packet['t'],packet['t_sig'])
        check(packet['t']['uid']==old and packet['t']['recipient']==packet['bundle']['s']['recipient'],'old identity')
        save(out/('issued-%02d.json'%rep),canon(packet))
        k('delete','pod','work','--wait=true','--grace-period=1','--timeout=45s')
        pod('work',json.loads(Path('image.json').read_bytes()))
        # No readiness dependency on the unused HTTP server of the workload.
        # The KBS samples the live UID through its own API connection.
        k('wait','--for=jsonpath={.status.phase}=Running','pod/work','--timeout=60s')
        obj=json.loads(k('exec','-i','work','--','python','-c',"""from client import *
p=json.load(sys.stdin)
try:
    reply=rpc('kbs','redeem',p)
except Exception as exc:
    reason=str(exc) if str(exc) in ('request expired','spent','challenge mismatch','pending or closed') else type(exc).__name__
    echo(dict(id=ID,error=reason,issued=p['query']['issued'],observed=stamp()))
else:
    echo(dict(id=ID,reply=reply))""",body=canon(packet)))
        if 'error' in obj:
            save(out/('error-%02d.json'%rep),canon(obj))
            raise ValueError('recreation: '+obj['error'])
        new=json.loads(k('get','pod','work','-ojson'))['metadata']['uid']
        check(old!=new and obj['id']['uid']==new,'new identity')
        rec=dict(rep=rep,previous=old,current=new,request=packet,observation=obj)
        save(out/('recreate-%02d.json'%rep),canon(rec))
        history.append(rec)
        check(obj['reply']['verdict']['reason']=='pod.identity' and obj['reply']['delivered'] is False,'replacement')
    save(out/'done.json',canon(dict(finish=time.time_ns(),recreated=len(history))))
def logs(out):
    lock()
    for role in ['opa','bao','issuer','verifier','kbs','witness']:
        p=out/(role+'.jsonl')
        if not p.exists():save(p,k('logs',role))
if __name__=='__main__':
    folder=Path(sys.argv[1])
    try:execute(folder)
    finally:
        if folder.is_dir() and not (folder/'kbs.jsonl').exists():logs(folder)
