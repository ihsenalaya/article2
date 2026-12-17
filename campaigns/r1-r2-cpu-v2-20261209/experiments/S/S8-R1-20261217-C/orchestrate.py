from qualify import require
from setup import *
import re,binding
import base64,csv,hashlib,io,json,os,secrets,selectors,signal,subprocess as sp,sys,tarfile,time
from pathlib import Path
def pipe(host,cmd):
    return sp.Popen(['ssh','-T','-F',str(LAB/'ssh_config'),'-o','ControlMaster=auto',
                     '-o','ControlPersist=80','-o','ControlPath='+str(LAB/('cpu-'+host)),host,cmd],
                     stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
_NET={}
def mint(name,uid,port,d):
    if not _NET:
        svc=json.loads(kub('-n default get svc kubernetes -ojson'))['spec']['clusterIP']
        cp=json.loads(kub('get node '+CP+' -ojson'))['status']['addresses']
        _NET.update(svc=svc,cp=next(a['address'] for a in cp if a['type']=='InternalIP'))
    svc,cp=_NET['svc'],_NET['cp']
    args=[TOOLS/'revision-mint-test-decision','--name='+name,'--namespace=run-'+name,'--target-name='+name,
          '--pod-uid='+uid,'--node-identity='+worker,'--exec-enforcement-mode=enforce',
          '--exec-default-action=allow',
          '--file-default-action=allow','--file-allowed-paths=/dev/null',
          '--network-default-action=deny','--network-allowed-cidrs=10.44.1.30/32,'+svc+'/32,'+cp+'/32',
          '--network-allowed-ports='+str(port)+',443,6443','--image-digest='+images['common-probe'],'--ttl=6m']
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
    aad='/'.join([here.name,d.name,uid]).encode()
    nonce=secrets.token_bytes(12)
    sealed=nonce+box.encrypt(nonce,raw.encode(),aad)
    with (private/'vault'/(d.name+'.gcm')).open('xb') as f:
        f.write(sealed)
        f.flush()
        os.fsync(f.fileno())
    write(d/'issuer.json',dict(archive_sha256=hashlib.sha256(sealed).hexdigest(),algorithm='Ed25519',verified=True,signer_sha256=hashlib.sha256(pin).hexdigest(),
          token_sha256=hashlib.sha256(raw.encode()).hexdigest(),payload_sha256=hashlib.sha256(payload).hexdigest(),uid=uid))
    value=token['payload']
    assert value['pod_uid']==uid and value['node_identity']==worker
    return dict(raw=base64.b64encode(signed).decode(),decision=binding.digest(value),decision_id=value['decision_id'],
        token_sha256=hashlib.sha256(raw.encode()).hexdigest(),expires=value['expires_at'],cidrs=value['network_policy_request']['allowed_cidrs'])

def fetch(name,d):
    allowed={'namespace-ready.json','setup.json','api.jsonl','anchors.jsonl','pod-before.json','client.jsonl','receiver.jsonl','policy.jsonl',
             'evidence.jsonl','D-before.json','D-after.json','P-before.json','P-after.json','T-before.json',
             'T-after.json','verdicts.jsonl','mutation.json','patch.json','response.json','retrieved.json','pod-after.json','agent.log','end.json'}
    allowed.update(['fixture.json','initial.json','pod.json','probe.jsonl','launcher.jsonl','T-active.json','P-active.json'])
    allowed.update(['maps-active.json','candidates.jsonl','identity.json','D-final.json','collection.json'])
    remote_path=base+'/'+name
    data=remote('cd '+remote_path+' && tar czf - .')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for member in archive:
            if member.isdir():continue
            f=Path(member.name).name
            assert member.isfile() and f in allowed
            raw=archive.extractfile(member).read()
            assert not any(token in raw for token in [b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer '])
            if (d/f).exists():assert (d/f).read_bytes()==raw
            else:write(d/f,raw)
    hashes=remote('cd '+remote_path+' && sha256sum *').decode().splitlines()
    for line in hashes:
        sha,f=line.split()
        assert f in allowed and hashlib.sha256((d/f).read_bytes()).hexdigest()==sha

def trial(row,d):
    start=time.monotonic()
    name=row['name']
    assert d.is_dir()
    write(d/'slot.json',dict(**row,utc=time.time_ns()))
    write(d/'public.hex',(json.loads((here/'keys.json').read_bytes())[row['version']]+'\n').encode())
    proc=pipe(PILOT,f'timeout 170 python3 -Bu {base}/pilot.py {name} '+row['version']+' '+row['condition']+' '+row['trial']+' '+str(int(row.get('delay_ms',0))))
    watcher=selectors.DefaultSelector()
    watcher.register(proc.stdout,selectors.EVENT_READ)
    clock=None
    ok=False
    try:
        while watcher.select(max(0,168+start-time.monotonic())):
            line=proc.stdout.readline()
            if not line:break
            msg=json.loads(line)
            op=msg['op']
            if op=='done':ok=True;break
            if op=='clock':
                nonce=secrets.token_hex(12)
                clock=pipe(worker,f'cat /proc/sys/kernel/random/boot_id; exec python3 -Bu {base}/probe_private_clocks.py --listen --address 10.44.1.20 --nonce {nonce}')
                boot=clock.stdout.readline().decode().strip()
                value=dict(json.loads(clock.stdout.readline()),nonce=nonce,boot=boot)
            elif op=='issue':value=mint(name,msg['uid'],msg['port'],d)
            elif op=='control':
                label=msg['label']
                assert label in [p+'-'+str(x) for p in ('before','after') for x in (32181,32182)]
                value=json.loads(ssh(worker,f"python3 -B {base}/worker.py control {int(msg['port'])} {name}-{label}").stdout)
                write(d/(label+'.json'),value)
            elif op=='active':
                uid,cid=msg['uid'],msg['cid']
                assert uid==json.loads((d/'issuer.json').read_text())['uid']
                assert re.fullmatch('[a-f0-9-]{36}',uid) and re.fullmatch('[a-f0-9]{64}',cid)
                value=json.loads(ssh(worker,f"sudo -n python3 -B {base}/worker.py active {uid} {cid} {row['trial']}").stdout)
            else:raise ValueError(op)
            proc.stdin.write((json.dumps(dict(ok=True,value=value))+'\n').encode());proc.stdin.flush()
    finally:
        watcher.close()
        proc.stdin.close()
        try:proc.wait(timeout=12)
        except sp.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
        if clock and clock.poll() is None:clock.terminate();clock.wait(timeout=6)
        (private/(name+'.stderr')).write_bytes(proc.stderr.read())
        fetch(name,d)
    duration=time.monotonic()-start
    write(d/'complete.json',dict(ok=ok,code=proc.returncode,elapsed_s=duration,utc=time.time_ns()))
    require(ok and proc.returncode==0 and duration<=175,'incomplete slot '+name)
    return name

def retire(name):
    # Only the fresh trial namespace, after sealing its export. Remove the Pod first.
    import re
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    kub('-n run-'+name+' delete pod '+name+' --ignore-not-found --wait=true --timeout=20s')
    kub('delete namespace run-'+name+' --ignore-not-found --wait=false')
    # The agent can emit a final report until it observes Pod disappearance.
    # The post-deletion boundary exports that report before deleting it.
