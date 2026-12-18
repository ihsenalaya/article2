"""Private CPU rehearsal. No remote endpoint or resource management."""
from common import *
import subprocess as sp,sys,tempfile,uuid,shutil,contextlib,datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
HERE10=Path(__file__).resolve().parent
OLD=HERE10.parent/'HCPU-R1-20261217'
R3=HERE10.parent/'H100-R3-20261217'
sys.path.append(str(OLD))
from assets import corpus
IMAGE='sha256:cc95730872a39d7dac898020eedcd0ae55fdc4e74a6d5a67ad41b19db9ac9b2b'
ROLES='opa bao signer issuer verifier kbs witness work'.split()
DOCKER=['docker','--context','desktop-linux']
def call(*args,timeout=45):
    p=sp.run(DOCKER+list(args),capture_output=True,timeout=timeout)
    if p.returncode:raise RuntimeError('Docker '+args[0]+': '+p.stderr.decode(errors='replace')[-320:])
    return p.stdout
def cert(name,ca=None):
    k=ec.generate_private_key(ec.SECP256R1())
    n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    now=datetime.datetime.now(datetime.timezone.utc)
    x=x509.CertificateBuilder().subject_name(n).issuer_name(ca[0].subject if ca else n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1))
    x=x.add_extension(x509.BasicConstraints(ca=not ca,path_length=None),critical=True)
    if ca:x=x.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),critical=False)
    return x.sign(ca[1] if ca else k,hashes.SHA256()),k
def init(folder,cache,out):
    docs=corpus(cache)
    ca=cert('E10-local-ephemeral')
    for role in ROLES:
        p=folder/role
        p.mkdir()
        c,k=cert(role,ca)
        (p/'ca.crt').write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
        (p/'tls.crt').write_bytes(c.public_bytes(serialization.Encoding.PEM))
        (p/'tls.key').write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    keys,boxes={},{}
    for i in range(10):
        group=[dict(id=q['id'],text=q['text']) for q in docs[i*10:i*10+10]]
        label=dict(ids=[q['id'] for q in group],batch=i+1)
        key=AESGCM.generate_key(256)
        iv=secrets.token_bytes(12)
        keys[str(i+1)]=b64(key)
        boxes[str(i+1)]=dict(aad=label,data=b64(iv+AESGCM(key).encrypt(iv,canon(group),canon(label))))
    check(len(set(keys.values()))==10,'key reuse')
    (folder/'deks').mkdir()
    (folder/'encrypted').mkdir()
    (folder/'deks/keys.json').write_bytes(canon(keys))
    (folder/'deks/hash.json').write_bytes(canon({k:digest(v) for k,v in boxes.items()}))
    (folder/'encrypted/boxes.json').write_bytes(canon(boxes))
    (out/'catalog.json').write_bytes(canon({k:dict(**v['aad'],box_digest=digest(v)) for k,v in boxes.items()}))
    code=folder/'code'
    code.mkdir()
    for f in ('common.py','bridge.py','client.py','service.py','matrix.py'):
        shutil.copyfile(HERE10/f,code/f)
    for f in ('model_adapter.py','h0.py','inputs.json'):
        shutil.copyfile(R3/f,code/f)
    for f in ('policy.rego','fixture.py'):
        shutil.copyfile(OLD/f,code/f)
    return {f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in code.iterdir()}
def mount(src,dst):
    return ['--mount','type=bind,source='+str(src)+',target='+dst+',readonly']
def inspect(tag):
    return json.loads(call('inspect',tag))[0]
def run(cache,out):
    check(call('context','inspect','desktop-linux','--format','{{.Endpoints.docker.Host}}').decode().strip()=='npipe:////./pipe/dockerDesktopLinuxEngine','local desktop required')
    check(call('image','inspect',IMAGE,'--format','{{.Id}}').decode().strip()==IMAGE,'pinned CPU image')
    out.mkdir(parents=True,exist_ok=False)
    name='rg-e10-local-'+secrets.token_hex(6)
    label='rg.local.owner='+name
    started=stamp()
    runinfo=dict(name=name,start=started,scope='isolated-docker-cpu',image=IMAGE)
    def event(tag):
        with (out/'stages.jsonl').open('ab') as f:f.write(canon(dict(event=tag,utc_ns=stamp()))+b'\n')
        print(tag,flush=True)
    event('reserved')
    with tempfile.TemporaryDirectory(dir=out.parent,prefix='tmp-'+name) as tmp:
        tmp=Path(tmp)
        ident=str(uuid.uuid4())
        runinfo['code']=init(tmp,cache,out)
        (out/'run.json').write_bytes(canon(runinfo))
        net=False
        try:
            call('network','create','--internal','--label',label,name)
            net=True
            check(json.loads(call('network','inspect',name))[0]['Internal'] is True,'network')
            env=['-e','UID_REAL='+ident,'-e','UID_NEXT='+str(uuid.uuid4()),'-e','NODE=local-cpu','-e','PIN_IMAGE='+IMAGE,'-e','MODEL='+hashlib.sha256((OLD/'inputs.json').read_bytes()).hexdigest(),'-e','GOMAXPROCS=1','-e','GOMEMLIMIT=88MiB','-e','PYTHONPATH=/app']
            for role in ROLES:
                cmd=['run','-d','--pull=never','--name',name+'-'+role,'--network',name,'--network-alias',role,'--label',label,
                     '--pids-limit','80','--restart=no','--read-only','--security-opt=no-new-privileges','--cap-drop=ALL',
                     '--tmpfs','/tmp:rw,noexec,nosuid,size=24m','--memory','192m' if role=='bao' else '112m','--cpus','0.8',
                     '-w','/run-local','--entrypoint','python','-e','ROLE='+role,*env,*mount(tmp/'code','/run-local'),*mount(tmp/role,'/private')]
                if role in ('work','kbs'):cmd+=mount(tmp/('deks' if role=='kbs' else 'encrypted'),'/data')
                if role=='work':
                    for other in ROLES[:-1]:
                        end=time.monotonic()+35
                        while b'"event":"ready"' not in call('logs',name+'-'+other):
                            check(inspect(name+'-'+other)['State']['Running'] and time.monotonic()<end,other+' not ready')
                            time.sleep(.5)
                    event('services-ready')
                call(*cmd,IMAGE,'-Bu','client.py' if role=='work' else 'service.py')
            event('work-running')
            wait=call('wait',name+'-work',timeout=650)
            check(wait.strip()==b'0','workload stopped')
            event('work-complete')
        finally:
            # Only resources by this unpredictable per-run label may be touched.
            ids=call('ps','-aq','--no-trunc','--filter','label='+label).decode().split()
            states={}
            for cid in ids:
                meta=inspect(cid)
                check(meta['Config']['Labels']['rg.local.owner']==name,'ownership changed')
                role=meta['Name'].split('-')[-1]
                check(role in ROLES and meta['Name']=='/'+name+'-'+role,'container identity')
                states[role]=dict(restarts=meta['RestartCount'],status=meta['State']['Status'],exit=meta['State']['ExitCode'],oom=meta['State']['OOMKilled'],image=meta['Image'])
                p=sp.run(DOCKER+['logs',cid],capture_output=True,timeout=30)
                (out/(role+'.jsonl')).write_bytes(p.stdout)
                if p.stderr:(out/(role+'.err')).write_bytes(p.stderr)
            if ids:call('rm','-f',*ids)
            if net:call('network','rm',name)
            check(not call('ps','-aq','--filter','label='+label).strip() and not call('network','ls','-q','--filter','label='+label).strip(),'cleanup')
            (out/'closure.json').write_bytes(canon(dict(states=states,removed=True,finished=stamp())))
            event('cleaned')
if __name__=='__main__':run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
