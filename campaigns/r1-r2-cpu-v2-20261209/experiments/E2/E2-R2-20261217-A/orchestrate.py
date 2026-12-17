from qualify import require
from setup import *
import re,binding
import base64,csv,hashlib,io,json,os,secrets,selectors,signal,subprocess as sp,sys,tarfile,threading,time
from pathlib import Path
def pipe(host,cmd):
    return sp.Popen(['ssh','-T','-F',str(LAB/'ssh_config'),'-o','ControlMaster=auto',
                     '-o','ControlPersist=80','-o','ControlPath='+str(LAB/('cpu-'+host)),host,cmd],
                     stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
_NET={}
def mint(name,uid,policy,generation,d):
    """Signed decision for policy number `policy`, as version `generation` of the decision of this Pod. The flags come from the seeded generator."""
    import e2model
    pol=e2model.policy(policy)
    args=[TOOLS/'revision-mint-test-decision','--name='+name,'--namespace=run-'+name,'--target-name='+name,
          '--pod-uid='+uid,'--node-identity='+worker,'--decision-version=%d'%generation,'--decision-epoch=1',
          '--image-digest='+images['busybox'],'--ttl=9m']+e2model.flags(pol)
    signed=sp.check_output(args,env=dict(os.environ,TRUST_ANCHOR_PRIVATE_KEY_HEX=get_keys('scheduler')['PRIVATE_KEY_HEX']))
    # Independently check the exact signed payload bytes before admission.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw=json.loads(next(l.split(': ',1)[1] for l in signed.decode().splitlines() if 'ai.sovereign.io/placement-token:' in l))
    token=json.loads(raw)
    payload=raw.removeprefix('{"payload":').rsplit(',"signature":',1)[0].encode()
    assert json.loads(payload)==token['payload'] and uid in payload.decode()
    pin=bytes.fromhex(get_keys('scheduler')['PUBLIC_KEY_HEX'])
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(token['signature']),payload)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    assert pin.hex()==json.loads((here/'scheduler.json').read_bytes())['public_hex']
    box=AESGCM((private/'archive.key').read_bytes())
    aad='/'.join([here.name,d.name,uid,'g%02d'%generation]).encode()
    nonce=secrets.token_bytes(12)
    sealed=nonce+box.encrypt(nonce,raw.encode(),aad)
    with (private/'vault'/('%s-g%02d.gcm'%(d.name,generation))).open('xb') as f:
        f.write(sealed)
        f.flush()
        os.fsync(f.fileno())
    value=token['payload']
    assert value['pod_uid']==uid and value['node_identity']==worker and value['decision_version']==generation
    write(d/('issuer-g%02d.json'%generation),dict(archive_sha256=hashlib.sha256(sealed).hexdigest(),algorithm='Ed25519',verified=True,signer_sha256=hashlib.sha256(pin).hexdigest(),
          token_sha256=hashlib.sha256(raw.encode()).hexdigest(),payload_sha256=hashlib.sha256(payload).hexdigest(),uid=uid,policy=policy,generation=generation,flags=e2model.flags(pol)))
    return dict(raw=base64.b64encode(signed).decode(),decision=binding.digest(value),decision_id=value['decision_id'],
        token_sha256=hashlib.sha256(raw.encode()).hexdigest(),expires=value['expires_at'])

ALLOWED_FILES={'namespace-ready.json','setup.json','api.jsonl','pod-before.json','pod-after.json','ops.jsonl','gens.jsonl','receiver.jsonl',
               'policy.jsonl','evidence.jsonl','D-final.json','P-final.json','verdicts.jsonl','initial.json','fixture.json','end.json'}
def allowed_file(f):
    return f in ALLOWED_FILES or re.fullmatch(r'(D|P)-g[0-9]{2}\.json',f) is not None

def fetch(name,d):
    remote_path=base+'/'+name
    data=remote('cd '+remote_path+' && tar czf - .')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for member in archive:
            if member.isdir():continue
            f=Path(member.name).name
            assert member.isfile() and allowed_file(f),f
            raw=archive.extractfile(member).read()
            assert not any(token in raw for token in [b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer '])
            if (d/f).exists():assert (d/f).read_bytes()==raw
            else:write(d/f,raw)
    hashes=remote('cd '+remote_path+' && sha256sum *').decode().splitlines()
    for line in hashes:
        sha,f=line.split()
        assert allowed_file(f) and hashlib.sha256((d/f).read_bytes()).hexdigest()==sha

def trial(row,d):
    import e2model,rcfg
    start=time.monotonic()
    name=row['name']
    assert d.is_dir()
    write(d/'slot.json',dict(**row,utc=time.time_ns()))
    write(d/'public.hex',(json.loads((here/'keys.json').read_bytes())[row['version']]+'\n').encode())
    limit=rcfg.POD_SECONDS+20
    proc=pipe(PILOT,f'timeout {limit} python3 -Bu {base}/pilot.py {name} '+row['version']+' '+row['condition']+' '+row['trial']+' '+str(row['first_policy'])+' '+str(row['count']))
    watcher=selectors.DefaultSelector()
    watcher.register(proc.stdout,selectors.EVENT_READ)
    listener=None
    ok=False
    try:
        while watcher.select(max(0,limit-2+start-time.monotonic())):
            line=proc.stdout.readline()
            if not line:break
            msg=json.loads(line)
            op=msg['op']
            if op=='done':ok=True;break
            if op=='prepare':
                # fresh writable directory for this Pod and the node-side receiver; both are removed with the slot
                value=json.loads(ssh(worker,f"sudo -n python3 -B {base}/worker.py prepare-e2 {name}").stdout)
                listener=pipe(worker,f'exec python3 -Bu {base}/worker.py listen-e2 {name}')
                first=listener.stdout.readline()
                assert json.loads(first)['listening']
                threading.Thread(target=lambda:[ (d/'receiver-worker.jsonl').open('ab').write(l) for l in listener.stdout],daemon=True).start()
            elif op=='issue':
                assert re.fullmatch('[a-f0-9-]{36}',msg['uid']) and 1<=int(msg['generation'])<=rcfg.PER_POD
                value=mint(name,msg['uid'],int(msg['policy']),int(msg['generation']),d)
            elif op=='maps':
                assert re.fullmatch('g[0-9]{2}',msg['label']) and all(re.fullmatch('[0-9]+',i) for i in msg['ids'])
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py maps '+' '.join(msg['ids'])).stdout)
                write(d/('maps-'+msg['label']+'.json'),value)
            else:raise ValueError(op)
            proc.stdin.write((json.dumps(dict(ok=True,value=value))+'\n').encode());proc.stdin.flush()
    finally:
        watcher.close()
        proc.stdin.close()
        try:proc.wait(timeout=12)
        except sp.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
        if listener and listener.poll() is None:listener.terminate();listener.wait(timeout=6)
        (private/(name+'.stderr')).write_bytes(proc.stderr.read())
        fetch(name,d)
        try:write(d/'writes.json',json.loads(ssh(worker,f"sudo -n python3 -B {base}/worker.py writes-e2 {name}").stdout))
        except Exception as e:write(d/'writes.json',dict(error=type(e).__name__))
    duration=time.monotonic()-start
    write(d/'complete.json',dict(ok=ok,code=proc.returncode,elapsed_s=duration,utc=time.time_ns()))
    require(ok and proc.returncode==0 and duration<=limit,'incomplete slot '+name)
    return name

def retire(name):
    # Only the fresh trial namespace, after sealing its export. Remove the Pod first.
    import re
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    kub('-n run-'+name+' delete pod '+name+' --ignore-not-found --wait=true --timeout=20s')
    kub('delete namespace run-'+name+' --ignore-not-found --wait=false')
    # The agent can emit a final report until it observes Pod disappearance.
    # The post-deletion boundary exports that report before deleting it.
