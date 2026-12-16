"""T trial orchestration for the previously enrolled dedicated lab."""
import base64,csv,hashlib,io,json,os,secrets,selectors,signal,subprocess as sp,sys,tarfile,time
from pathlib import Path
from qualify import ssh,remote,kub,get_keys,TOOLS,LAB,PILOT,CP,WORKERS,write,require
here=Path(__file__).resolve().parent
frozen=here.parents[2]/'protocol'/'T00-R1-20261216'
worker=WORKERS[0]
images=json.loads((here/'images.json').read_text())
private=Path(os.environ['R'])
base='/var/tmp/rgp-'+os.environ['P_SESSION']
def pins():
    return json.loads((here/'pins.json').read_bytes())
def pipe(host,cmd):
    return sp.Popen(['ssh','-T','-F',str(LAB/'ssh_config'),'-o','ControlMaster=auto',
                     '-o','ControlPersist=80','-o','ControlPath='+str(LAB/('cpu-'+host)),host,cmd],
                     stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
def upload():
    files=[here/x for x in ('pilot.py','images.json','isolated.py','worker.py')]
    files+=[TOOLS/'collect-evidence',TOOLS/'verify-evidence',here.parents[2]/'scripts'/'appraise_evidence.py',
           here.parents[2]/'scripts'/'probe_private_clocks.py']
    public=pins()[worker]
    key=private/'public.hex'
    if not key.exists():write(key,(public+'\n').encode())
    assert key.read_text().strip()==public
    for host,sources in [(PILOT,files+[key,here/'pins.json']),(worker,[private/'client',here/'worker.py',files[-1]])]:
        ssh(host,'mkdir -m 755 '+base)
        for src in sources:
            raw=src.read_bytes()
            path=base+'/'+src.name
            r=ssh(host,f'cat > {path} && chmod 755 {path} && sha256sum {path}',body=raw)
            assert hashlib.sha256(raw).hexdigest()==r.stdout.decode().split()[0]
    assert hashlib.sha256((private/'client').read_bytes()).hexdigest()==images['client_sha256']
def mint(name,uid,port,d):
    args=[TOOLS/'mint-test-decision','--name='+name,'--namespace=run-'+name,'--target-name='+name,
          '--pod-uid='+uid,'--node-identity='+worker,'--exec-enforcement-mode=enforce',
          '--exec-default-action=deny','--exec-allowed-paths=/bin/sleep',
          '--file-default-action=deny','--file-allowed-paths=/etc/hosts',
          '--network-default-action=deny','--network-allowed-cidrs=10.44.1.30/32',
          '--network-allowed-ports='+str(port),'--image-digest='+images['busybox'],'--ttl=6m']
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
    return base64.b64encode(signed).decode()

def snapshot(ids):
    assert all(x.isdigit() for x in ids)
    r=ssh(worker,'sudo -n python3 -B '+base+'/worker.py maps '+' '.join(ids))
    return json.loads(r.stdout)

def fetch(name,d):
    allowed={'setup.json','api.jsonl','anchors.jsonl','pod-before.json','client.jsonl','receiver.jsonl','policy.jsonl',
             'evidence.jsonl','D-before.json','D-after.json','P-before.json','P-after.json','T-before.json',
             'T-after.json','verdicts.jsonl','mutation.json','patch.json','response.json','retrieved.json','pod-after.json','agent.log','end.json'}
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
    name='rgp-'+row['slot'].lower()+'-'+secrets.token_hex(4)
    d.mkdir(parents=True,exist_ok=False)
    write(d/'slot.json',dict(**row,name=name,utc=time.time_ns()))
    write(d/'public.hex',(pins()[worker]+'\n').encode())
    proc=pipe(PILOT,f'timeout 114 python3 -Bu {base}/pilot.py {name} '+row['case']+' '+row['changed_field'])
    watcher=selectors.DefaultSelector()
    watcher.register(proc.stdout,selectors.EVENT_READ)
    clock=None
    ok=False
    try:
        while watcher.select(max(0,116+start-time.monotonic())):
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
            elif op=='alternate':
                from oracle import valid,payload
                from retired import retired
                obj=msg['report']
                assert obj['metadata']['name']==name and obj['spec']['nodeName']==worker and valid(obj,pins()[worker])
                if row['case']=='other':
                    value=ssh(WORKERS[1],'sudo -n /var/lib/runtimeguard/t-node-v1/witness '+pins()[worker],
                              body=json.dumps(obj).encode()).stdout.decode().strip()
                else:
                    assert row['case']=='retired'
                    legacy,pub=retired()
                    assert pub==(frozen/'retired.hex').read_text().strip() and pub not in pins().values()
                    value=legacy.sign(payload(obj)).hex()
            elif op=='control':
                label=msg['label']
                assert label in ['control-before','control-after','control-flush']
                value=json.loads(ssh(worker,f"python3 -B {base}/worker.py control {int(msg['port'])} {name}-{label}").stdout)
                write(d/(label+'.json'),value)
            elif op=='maps':
                snap=snapshot(msg['ids'])
                assert msg['label'] in ('before','after')
                write(d/('maps-'+msg['label']+'.json'),snap)
                if msg['label']=='before':
                    for c in snap['data']['configs'].values():
                        v=c['value']
                        mode=v['enforcement_mode'] if isinstance(v,dict) else int(str(v[0]),0)
                        assert mode==1
                value=True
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
    require(ok and proc.returncode==0 and duration<=120,'incomplete slot '+name)
    return name

def retire(name):
    # Only the fresh trial namespace, after sealing its export. Remove the Pod first.
    import re
    assert re.fullmatch('rgp-(?:t-[0-9]{3}|pilot)-[0-9a-f]{8}',name)
    kub('-n run-'+name+' delete pod '+name+' --ignore-not-found --wait=true --timeout=20s')
    kub('delete namespace run-'+name+' --ignore-not-found --wait=false')
    # The agent can emit a final report until it observes Pod disappearance.
    # The post-deletion boundary exports that report before deleting it.
