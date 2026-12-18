"""Result witness for the single, full, non-MIG GPU only. No key release."""
import hashlib,json,os,re,base64

def cuda_identity(lib):
    import ctypes as c
    device=c.c_int(-1)
    raw=(c.c_ubyte*16)()
    bus=c.create_string_buffer(48)
    if (lib.cuCtxGetDevice(c.byref(device))!=0 or device.value!=0 or
        lib.cuDeviceGetUuid_v2(c.byref(raw),device)!=0 or
        lib.cuDeviceGetPCIBusId(bus,len(bus),device)!=0):
        raise ValueError('no live CUDA context on device zero')
    h=bytes(raw).hex()
    return dict(uuid='GPU-'+'-'.join((h[:8],h[8:12],h[12:16],h[16:20],h[20:])),pci=bus.value.decode('ascii'))

def register_result(response,expected):
    import ctypes as c,torch
    line=json.dumps(response,allow_nan=False).encode()
    try:
        if torch.cuda.current_device()!=0 or torch.cuda.device_count()!=1:
            raise ValueError('not the assigned single GPU')
        torch.cuda.synchronize()
        obs=cuda_identity(c.CDLL('libcuda.so.1'))
        if obs['uuid']!=expected['gpu']:
            raise ValueError('wrong CUDA UUID')
        obs.update(uid=expected['uid'],leaf=expected['leaf'],pid=expected['pid'],
                   assignment=expected['assignment_hash'],result=hashlib.sha256(line).hexdigest())
        fd=os.open('/tmp/rg-cuda-result.json',os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(json.dumps(obs,allow_nan=False).encode())
    except Exception:
        print(line.decode(),flush=True)
        raise
    return response

def need(ok):
    if not ok: raise ValueError('invalid result-to-device evidence')

def pci(addr):
    need(re.fullmatch(r'[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]',addr) is not None)
    return tuple(int(h,16) for h in re.split('[:.]',addr))

def sha(b):return hashlib.sha256(b).hexdigest()

def validate(facts,ob,m,original,result):
    need(set(facts)=={'uid','leaf','pid','assignment','result','uuid','pci'})
    need(facts['result']==sha(result) and pci(facts['pci'])==pci(ob['PCI']))
    need(facts['uuid']==ob['GPU']==original['GPU']==m['GPU'])
    need(facts['uid']==ob['UID']==m['UID']==original['UID'] and facts['pid']==ob['PID']==m['PID'])
    need(m['Container']==ob['ContainerID'] and m['Boot']==ob['Boot'])
    need(str(facts['leaf'])==ob['Cgroup']==m['Cgroup']==original['Cgroup'])
    need(facts['assignment']==original['Assignment'] and original['Node']==m['Node']==ob['Node'])

def derive(original,facts,salt):
    need(len(salt)==32)
    raw=json.dumps(facts,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    return dict(original,Nonce=sha(b'RuntimeGuard/H0/output/v1\0'+salt+bytes.fromhex(original['Nonce'])+hashlib.sha256(raw).digest()))

def check_quote(raw,facts,nonce,prior):
    need(raw['uuid_sha256']==sha(facts['uuid'].encode()) and pci(raw['pci'])==pci(facts['pci']))
    need(raw['attestationCertChain']==prior['attestationCertChain'] and len(raw['attestationCertChain'])>0)
    need(raw['uuid_sha256']==prior['uuid_sha256'] and raw['attestationReport']!=prior['attestationReport'])
    need(raw['process_found'] is True)
    report=base64.b64decode(raw['attestationReport'],validate=True)
    need(report[4:36].hex()==nonce)
    return report

READ="""python3 -IB - <<'PY'
import os,stat
fd=os.open('/proc/PID_HERE/root/tmp/rg-cuda-result.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
s=os.fstat(fd)
assert stat.S_ISREG(s.st_mode) and 0<s.st_size<=4096 and s.st_nlink==1
os.write(1,os.read(fd,4096))
PY"""

LIVE=""" gpu=n.nvmlDeviceGetHandleByIndex(0)
 bus=n.nvmlDeviceGetPciInfo(gpu).busId
 if not isinstance(bus,str):bus=bus.decode('ascii')
 procs=n.nvmlDeviceGetComputeRunningProcesses(gpu)
 found=any(r.pid==PID_HERE for r in procs)"""

def take(a,w):
    o=a.local(w/'observation')
    pid=o['PID']
    need(type(pid) is int and pid>1)
    sub=w/'postflight'
    sub.mkdir(mode=0o700)
    a.saveb(sub/'cuda',a.sh(READ.replace('PID_HERE',str(pid)),timeout=4))
    facts=a.local(sub/'cuda')
    old=a.local(w/'verifier')['Session']
    m=a.local(w/'mapping')
    validate(facts,o,m,old,(w/'result').read_bytes())
    need(sha(a.wire(m))==old['Assignment'])
    salt=os.urandom(32)
    a.saveb(sub/'salt',salt)
    ctx=derive(old,facts,salt)
    nonce=sha(a.wire(dict(Domain='RuntimeGuard/session/v1',Session=ctx)))
    a.saveb(sub/'session',ctx)
    template=(a.s/'nvml.sh.txt').read_text()
    need(template.count(' gpu=n.nvmlDeviceGetHandleByIndex(0)')==1 and template.count(' evidence={}')==1)
    code=template.replace(' gpu=n.nvmlDeviceGetHandleByIndex(0)',LIVE.replace('PID_HERE',str(pid))).replace(
        ' evidence={}',' evidence=dict(pci=bus,process_found=found)')
    a.saveb(sub/'nvml',a.sh(code%nonce,timeout=6))
    rec=a.local(sub/'nvml')
    report=check_quote(rec,facts,nonce,a.local(w/'nvml'))
    a.saveb(sub/'record',[dict(arch='HOPPER',nonce=nonce,evidence=rec['attestationReport'],certificate=rec['attestationCertChain'])])
    a.saveb(sub/'raw-hash',dict(report_sha256=sha(report)))

def finish(a,w,attest):
    """The device evidence was sampled live. The second CPU quote is a later corroboration."""
    ob=a.local(w/'observation')
    m=a.local(w/'mapping')
    initial=a.local(w/'verifier')['Session']
    sub=w/'postflight'
    facts=a.local(sub/'cuda')
    validate(facts,ob,m,initial,(w/'result').read_bytes())
    ctx=derive(initial,facts,(sub/'salt').read_bytes())
    need(ctx==a.local(sub/'session') and initial['Assignment']==sha(a.wire(m)))
    nonce=sha(a.wire(dict(Domain='RuntimeGuard/session/v1',Session=ctx)))
    check_quote(a.local(sub/'nvml'),facts,nonce,a.local(w/'nvml'))
    need(nonce!=a.local(w/'external')['Challenge'] and nonce==a.local(sub/'record')[0]['nonce'])
    attest(sub,m,initial['Assignment'],ctx)
    receipt=a.local(sub/'external')
    fix=a.local(sub/'nras/fixture.json')
    need(fix['UEID']==m['UEID'] and receipt['Challenge']==nonce and receipt['Assignment']==initial['Assignment'])
    need(receipt['KeyName']==initial['KeyName'] and receipt['may_release'] is False)
    cut=a.local(w/'result-boundary.json')
    need(cut['result_sha256']==facts['result'] and cut['valid'] and cut['authorized_and_compliant'])
    a.saveb(w/'corroborated',dict(cuda_nvml_assignment=True,live_compute_pid=True,challenge=nonce,
             result=facts['result'],proof=sha((sub/'external').read_bytes()),release=False))
