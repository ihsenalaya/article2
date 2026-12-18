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
def mint_one(name,uid,version,ttl,app,config,mode):
    """Signed decision `version` of this Pod, carrying the frozen policy of the application (e5model.policy). Returns the manifest as JSON and the checked token."""
    import b1model,yaml
    assert app==b1model.APP and config in b1model.RG_CONFIGS and mode in b1model.MODES
    args=[TOOLS/'revision-mint-test-decision','--name='+name,'--namespace=run-'+name,'--target-name='+name,
          '--pod-uid='+uid,'--node-identity='+worker,'--decision-version=%d'%version,'--decision-epoch=1',
          '--image-digest='+images[b1model.IMAGE],'--ttl='+ttl]+b1model.rg_flags(mode)
    signed=sp.check_output(args,env=dict(os.environ,TRUST_ANCHOR_PRIVATE_KEY_HEX=get_keys('scheduler')['PRIVATE_KEY_HEX']))
    raw=json.loads(next(l.split(': ',1)[1] for l in signed.decode().splitlines() if 'ai.sovereign.io/placement-token:' in l))
    token=json.loads(raw)
    payload=raw.removeprefix('{"payload":').rsplit(',"signature":',1)[0].encode()
    assert json.loads(payload)==token['payload'] and uid in payload.decode()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pin=bytes.fromhex(get_keys('scheduler')['PUBLIC_KEY_HEX'])
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(token['signature']),payload)
    assert pin.hex()==json.loads((here/'scheduler.json').read_bytes())['public_hex']
    value=token['payload']
    assert value['pod_uid']==uid and value['node_identity']==worker and value['decision_version']==version
    docs=[x for x in yaml.safe_load_all(signed.decode()) if x]
    manifest=next(x for x in docs if x.get('kind')=='AIPlacementDecision')
    return dict(version=version,letter='F',manifest=json.dumps(manifest,separators=(',',':')),raw=raw,payload=payload,
                token_sha256=hashlib.sha256(raw.encode()).hexdigest(),payload_sha256=hashlib.sha256(payload).hexdigest(),decision_id=value['decision_id'],expires=value['expires_at'])
def mint_batch(name,uid,first,count,ttl,label,d,app,config,mode):
    """`count` signed decisions, versions first..first+count-1, minted in parallel. The raw tokens are sealed in the private vault, the hashes are public."""
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    with ThreadPoolExecutor(8) as pool:
        out=list(pool.map(lambda v:mint_one(name,uid,v,ttl,app,config,mode),range(first,first+count)))
    box=AESGCM((private/'archive.key').read_bytes())
    aad='/'.join([here.name,d.name,uid,label]).encode()
    nonce=secrets.token_bytes(12)
    sealed=nonce+box.encrypt(nonce,json.dumps([x['raw'] for x in out]).encode(),aad)
    with (private/'vault'/('%s-%s.gcm'%(d.name,label))).open('xb') as f:
        f.write(sealed);f.flush();os.fsync(f.fileno())
    with (d/('issuer-%s.jsonl'%label)).open('x') as f:
        for x in out:
            f.write(json.dumps(dict(version=x['version'],letter=x['letter'],token_sha256=x['token_sha256'],payload_sha256=x['payload_sha256'],decision_id=x['decision_id'],expires=x['expires'],
                                    batch_sha256=hashlib.sha256(sealed).hexdigest(),uid=uid),separators=(',',':'))+'\n')
    return [dict(version=x['version'],manifest=x['manifest'],token_sha256=x['token_sha256']) for x in out]

ALLOWED_FILES={'namespace-ready.json','setup.json','api.jsonl','pod-before.json','pod-after.json','pod-before-load.json','pod-after-load.json','ops.jsonl','evidence.jsonl','D-start.json','P-start.json','D-final.json','P-final.json',
               'initial.json','fixture.json','fixture-load.json','end.json','probes.jsonl','helper.json','helper.err','tool-pods.json','cmd-load.out'}
def allowed_file(f):
    return f in ALLOWED_FILES or re.fullmatch(r'[TV]-[a-z]{1,8}\.json',f) is not None or re.fullmatch(r'facts-[a-z0-9-]{1,16}\.json',f) is not None or re.fullmatch(r'cmd-[0-9]{2}\.(out|err)',f) is not None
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
    import b1model,rcfg
    start=time.monotonic()
    name=row['name']
    assert d.is_dir()
    write(d/'slot.json',dict(**row,utc=time.time_ns()))
    write(d/'public.hex',(json.loads((here/'keys.json').read_bytes())[row['version']]+'\n').encode())
    limit=rcfg.POD_SECONDS+20
    assert row['app']==b1model.APP and row['kind'] in b1model.KIND and row['config'] in b1model.CONFIGS and row['agent_mode'] in b1model.MODES and int(row['procs'])>=1
    proc=pipe(PILOT,f'timeout {limit} python3 -Bu {base}/pilot.py {name} '+row['version']+' '+row['config']+' '+row['trial']+' '+str(row['pod'])+' '+row['app']+' '+row['kind']+' '+row['condition']+' '+str(int(row['rate']))+' '+row['agent_mode']+' '+str(int(row['procs'])))
    watcher=selectors.DefaultSelector()
    watcher.register(proc.stdout,selectors.EVENT_READ)
    listener=None
    ok=False
    beat=0
    try:
        while watcher.select(max(0,limit-2+start-time.monotonic())):
            line=proc.stdout.readline()
            if not line:break
            msg=json.loads(line)
            op=msg['op']
            if op=='done':ok=True;break
            if op=='issue-batch':
                assert re.fullmatch('[a-f0-9-]{36}',msg['uid']) and re.fullmatch('L[0-9]',msg['label']) and 1<=int(msg['count'])<=300 and re.fullmatch('[0-9]{1,2}m',msg['ttl'])
                assert msg['app']==row['app'] and msg['config']==row['config'] and msg['mode']==row['agent_mode'] and msg['config'] in b1model.RG_CONFIGS,'application, configuration or mode of the slot'
                value=mint_batch(name,msg['uid'],int(msg['first']),int(msg['count']),msg['ttl'],msg['label']+'-%d'%int(msg['first']),d,msg['app'],msg['config'],msg['mode'])
            elif op=='beat':
                assert re.fullmatch('[a-z0-9-]{1,12}',msg['label']);value=None
            elif op=='facts':
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label']) and re.fullmatch('rgs-[a-z0-9-]+',msg['prefix']) and msg['prefix']==name
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py facts '+msg['prefix']+(' reset' if msg.get('reset') else '')).stdout)
                write(d/('facts-'+msg['label']+'.json'),value)
            elif op=='cpu':
                uids=list(msg['uids'])+([identity()['uid']] if msg.get('agent') else [])     # `agent`: the cgroup of the RuntimeGuard agent Pod of the node is read as well
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label']) and all(re.fullmatch('[a-f0-9-]{36}',u) for u in uids) and len(uids)<=6
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py cpu '+' '.join(uids)).stdout)
                write(d/('cpu-'+msg['label']+'.json'),value)
            elif op=='bpf':
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label'])
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py bpf').stdout)
                write(d/('bpf-'+msg['label']+'.json'),value)
            elif op=='maps':
                assert re.fullmatch('[A-Za-z0-9-]{1,12}',msg['label']) and all(re.fullmatch('[0-9]+',i) for i in msg['ids'])
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py maps '+' '.join(msg['ids'])).stdout)
                write(d/('maps-'+msg['label']+'.json'),value)
            elif op=='counters':
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label'])
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py counters').stdout)
                write(d/('counters-'+msg['label']+'.json'),value)
            elif op=='gate':
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label']) and msg['action'] in ('create','remove') and msg['name']==name
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py gate '+msg['action']+' '+msg['name']).stdout)
                write(d/('gate-'+msg['label']+'.json'),value)
            elif op=='trace':
                assert re.fullmatch('[a-z0-9-]{1,16}',msg['label']) and msg['action'] in ('start','mark','stop')
                if msg['action']=='start':
                    assert re.fullmatch('[a-f0-9-]{36}',msg['uid']);args=' start '+msg['uid']
                elif msg['action']=='mark':
                    assert re.fullmatch('[a-z0-9-]{1,16}',msg['name']);args=' mark '+msg['name']
                else:args=' stop'
                value=json.loads(ssh(worker,'sudo -n python3 -B '+base+'/worker.py trace'+args).stdout)
                if msg['action']=='stop':
                    (d/('trace-'+msg['label']+'.jsonl')).write_text(''.join(json.dumps(x,separators=(',',':'))+'\n' for x in value['rows']));value=dict(rows=len(value['rows']),meta=value.get('meta'))
                    write(d/('trace-'+msg['label']+'-meta.json'),value)
            else:raise ValueError(op)
            # Durable progress for the supervisor: a slot of several minutes must not look stalled (its idle limit is 300 s without a new stage).
            beat+=1
            (private/'steps'/('%s-beat%02d.done'%(name,beat))).write_text(json.dumps(dict(utc=time.time_ns(),op=op))+'\n')
            proc.stdin.write((json.dumps(dict(ok=True,value=value))+'\n').encode());proc.stdin.flush()
    finally:
        watcher.close()
        proc.stdin.close()
        try:proc.wait(timeout=12)
        except sp.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
        (private/(name+'.stderr')).write_bytes(proc.stderr.read())
        fetch(name,d)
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
