"""Controller for an exclusive LEGACY segment. Launch through power.py only."""
import os,sys,time,json,threading,traceback,hashlib,tarfile,shutil,base64,zlib,secrets,re,gzip
import concurrent.futures as cf
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from transport import *
import setup_legacy,clocks_legacy,decisions,plan,retire
if not __debug__:raise RuntimeError('checks required')
action,session=sys.argv[1:]
assert re.fullmatch(r'\d{8}T\d{6}Z-(solo|split)',session)
private=Path(os.environ['LEGACY_PRIVATE'])
pub=Path(os.environ['LEGACY_PUB'])
out=pub/'sessions'/session
lease=json.loads((private/'lease.json').read_bytes())
workers=[A];assert session.endswith('-solo')
assert set(lease['roles'])==set([CP,PILOT,*workers])
nsdir='/var/tmp/rg-legacy'
bin=nsdir+'/bin'
NS=10**9
def beat(msg):
    (private/'progress').touch()
    print(time.strftime('%H:%M:%S'),msg,flush=True)
    # Never rename over a file that a concurrent Windows Git reader can hold.
    # These are display messages. The supervisor uses the private mtime above.
    try:
        with (out/'progress.jsonl').open('ab') as progress:
            progress.write(json.dumps(dict(utc=time.time(),step=msg)).encode()+b'\n')
    except PermissionError:
        print('public progress temporarily unavailable',flush=True)
def save(p,v):
    tmp=p.with_suffix('.partial')
    tmp.write_bytes(v if isinstance(v,bytes) else json.dumps(v,indent=2,allow_nan=False).encode()+b'\n')
    for i in range(31):
        try:
            tmp.replace(p)
            break
        except PermissionError:
            if i==30:raise
            time.sleep(.15)
def lastpush():
    return json.loads((private.parent/'confirmed.jsonl').read_text().splitlines()[-1])
def check():
    assert time.time()-lastpush()['epoch']<1750,'publication overdue'
    assert shutil.disk_usage(out).free>370*2**20,'insufficient spool space'
    last=json.loads((LAB/'rgcc01-local/allocations.jsonl').read_text().splitlines()[-1])
    assert last==lease and last['event']=='open'
def multi(fn,items):
    with cf.ThreadPoolExecutor(5) as pool:return list(pool.map(fn,items))
def online(host):
    for i in range(60):
        try:
            raw=ssh(host,"hostname; uname -r; nproc; cat /proc/sys/kernel/random/boot_id; timedatectl show -p NTPSynchronized --value; df -B1 --output=avail /var/tmp | tail -1",timeout=12).decode().splitlines()
            assert raw[0]==host and raw[2]==('8' if host in workers else '4') and raw[4]=='yes' and int(raw[5])>2**30
            assert raw[1] in {'6.8.0-1064-azure','6.8.0-1074-azure','6.8.0-1077-azure'}
            return raw
        except Exception:
            if i>=59:raise
            time.sleep(3)
def stage():
    check()
    assert hashlib.sha256((BUILD/'revision-verify-evidence').read_bytes()).hexdigest()=='46d155d7484dbb70e96876431c97eed945d2dc869012285c413528ef804e0566'
    beat('waiting for SSH and time sync')
    hosts=[PILOT,CP,*workers]
    verified=multi(online,hosts)
    for i in range(80):
        try:
            nodes=json.loads(kub('get nodes -o json'))['items']
            ok=[v['metadata']['name'] for v in nodes if any(c['type']=='Ready' and c['status']=='True' for c in v['status']['conditions'])]
            if set(ok)==set([CP,*workers]):break
        except Exception:pass
        time.sleep(3)
    else:raise RuntimeError('cluster readiness')
    assert not kub('get runtimesecuritypolicies -A -oname').strip()
    assert not kub('get ns -oname | grep ^namespace/run-rgs- || true').strip()
    pre=dict(hosts=verified,nodes=ok,source=lastpush()['sha'],app=decisions.IMAGE,
             pilot_sha256=hashlib.sha256((HERE/'pilot.py').read_bytes()).hexdigest(),
             verifier_sha256=hashlib.sha256((LAB/'s-r2-offline-20261216/all/bin/revision-verify-evidence').read_bytes()).hexdigest(),
             scheduler_public=json.loads((LAB/'scheduler.keys.json').read_bytes())['PUBLIC_KEY_HEX'])
    save(out/'preflight.json',pre)
    beat('staging measurements')
    (private/'staging').touch()
    for h in [PILOT,*workers]:
        ssh(h,f'mkdir -m755 {nsdir} && echo {session} > {nsdir}/owner && mkdir -m755 {bin} {nsdir}/run')
        (private/(h+'.dir')).touch()
    send(PILOT,HERE/'pilot.py',bin+'/pilot.py')
    send(PILOT,HERE/'pins.json',bin+'/pins.json')
    send(PILOT,LAB/'s-r2-offline-20261216/all/bin/revision-verify-evidence',bin+'/verify-evidence')
    for script in ('worker.py','profile_read.py'):send(A,HERE/script,bin+'/'+script)
    clocks_legacy.install(workers)
    save(out/'clock-check.json',clocks_legacy.sample(workers,out,'admission'))
    beat('check baseline and install audit profile')
    save(private/'archive.key',secrets.token_bytes(32))
    setup_legacy.setup(private,out,session)
    beat('setup ready')

def clear(ns):
    assert re.fullmatch('run-rgs-lg-[a-f0-9]{12}',ns)
    obj=kub(f'get namespace {ns} -ojson --ignore-not-found')
    if obj:
        assert json.loads(obj)['metadata']['labels']['legacy-owner']==session
        kub('delete namespace '+ns+' --wait=true --timeout=150s',timeout=170)
    time.sleep(2.2)
    for i in range(60):
        ev=json.loads(kub('get runtimeplacementevidences -n aiops-system -o json'))['items']
        remnants=[v for v in ev if v.get('spec',{}).get('targetRef',{}).get('namespace')==ns]
        if remnants:
            names=[v['metadata']['name'] for v in remnants]
            assert all(re.fullmatch(ns[4:]+'-[0-9]{3}',n) and v['spec']['policyRef']==v['spec']['targetRef']=={'name':n,'namespace':ns} for n,v in zip(names,remnants))
            raw=json.dumps(remnants,separators=(',',':')).encode()
            safe(raw)
            save(out/(ns+'-'+str(i)+'.json.gz'),gzip.compress(raw))
            kub('-n aiops-system delete runtimeplacementevidences '+' '.join(names)+' --wait=true --timeout=150s',timeout=200)
        if not remnants and not kub('get runtimesecuritypolicies -A -oname').strip():return
        time.sleep(1)
    raise RuntimeError('residual resources')
def restore():
    beat('restoration')
    errors=[]
    for f in private.glob('run-rgs-lg-*'):
        try:clear(f.name);f.unlink()
        except Exception as e:errors.append(str(e))
    if (private/'staging').exists():
        try:setup_legacy.restore(private,out,session)
        except Exception:
            traceback.print_exc()
            errors.append('restore')
    for h in [*workers,PILOT]:
        if (private/(h+'.dir')).exists():
            try:
                ssh(h,f"test ! -L {nsdir} && test \"$(cat {nsdir}/owner)\" = {session} && sudo -n python3 -c 'import shutil;shutil.rmtree(\"{nsdir}\")'")
            except Exception as e:errors.append(str(e))
    assert not errors,errors
    beat('restored')
def unpack(line):
    if line.startswith(b'Z'):line=zlib.decompress(base64.b64decode(line[1:]))
    return json.loads(line)

def safe(data):
    for token in [b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer ',b'client-key-data',b'PRIVATE_KEY_HEX',b'AGENT_SIGNING_KEY_HEX']:
        if token in data:raise ValueError('unsuitable for public export')

def archive(folder,d):
    members={}
    with tarfile.open(d/'observation.partial','w:gz',compresslevel=6) as tar:
        for p in sorted(folder.rglob('*')):
            if p.is_file():
                raw=p.read_bytes()
                safe(raw)
                rel=p.relative_to(folder).as_posix()
                members[rel]=hashlib.sha256(raw).hexdigest()
                tar.add(p,arcname=rel)
    path=d/'raw.tar.gz'
    (d/'observation.partial').replace(path)
    with tarfile.open(path,'r:gz') as f:
        assert members=={m.name:hashlib.sha256(f.extractfile(m).read()).hexdigest() for m in f}
    save(d/'manifest.json',dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),members=members))
    for f in ('events.csv','uid.csv'):
        if (folder/f).exists():shutil.copyfile(folder/f,d/f)
