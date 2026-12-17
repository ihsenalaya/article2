"""Windows staging client. One private Docker Desktop volume, no cloud or Docker login."""
import ctypes, argparse, hashlib, json, os, shutil, subprocess as sp, time
from pathlib import Path
from urllib.request import Request, urlopen

HERE=Path(__file__).resolve().parent
MODEL=json.loads((HERE/"inputs.json").read_bytes())["model"]
IMAGE="python@sha256:8ca9f9d0f4df2af674092e7e9d79ce7985e783cecfe070f8ea850801b6520bf7"
VOLUME="runtimeguard-qwen-a09a35458c70-h100-r3"
DESKTOP=["docker","--context","desktop-linux"]
GUARD=8*1024**3
def require(ok,why):
    if not ok:
        raise RuntimeError(why)
def docker(*args):
    return sp.check_output(DESKTOP+list(args),text=True).strip()
def memory_guard():
    if os.name!="nt":
        raise RuntimeError("Docker Desktop for Windows only")
    m=(ctypes.c_ulonglong*8)()
    m[0]=ctypes.sizeof(m)
    require(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))!=0,"host memory unavailable")
    require(m[2]>=1024**3 and m[4]>=2*1024**3,"low host memory, defer bulk IO")

def space():
    memory_guard()
    n=shutil.disk_usage(os.environ["SystemDrive"]+"\\").free
    require(n>GUARD,"local disk reserve reached")
    return n

# No GPU, network, Docker API or host directories in this helper.
STORE=r"""
from pathlib import Path
import hashlib,sys,os,json
model=json.loads(sys.argv[1])
root=Path('/cache')
def check(ok):
    if not ok: raise ValueError('artifact validation')
def digest(path,entry):
    h=hashlib.sha256() if 'sha256' in entry else hashlib.sha1(b'blob '+str(entry['size']).encode()+b'\0')
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(2**20),b''):
            h.update(chunk)
            if f.tell() % (16*2**20)==0:
                os.posix_fadvise(f.fileno(),0,f.tell(),os.POSIX_FADV_DONTNEED)
    return path.stat().st_size==entry['size'] and h.hexdigest()==entry.get("sha256",entry["git_blob"])
if len(sys.argv)==2:
    check({f.name for f in root.iterdir()}=={p['name'] for p in model['files']})
    for e in model['files']:
        p=root/e['name']
        check(not p.is_symlink() and p.is_file() and digest(p,e))
        print('read-only verified',p.name,p.stat().st_size,flush=True)
else:
    e=next(x for x in model['files'] if x['name']==sys.argv[2])
    p=root/e['name']
    check(p.parent==root and not p.is_symlink())
    if p.exists():
        check(p.is_file() and digest(p,e))
        print('cached',flush=True)
    else:
        tmp=p.with_suffix(p.suffix+'.partial')
        other=p.with_suffix(p.suffix+'.first')
        check(not tmp.is_symlink() and not other.is_symlink())
        if other.exists():
            check(not tmp.exists() and other.is_file() and other.stat().st_size<=e['size'])
            tmp=other
        if tmp.exists():
            check(tmp.is_file() and tmp.stat().st_size<=e['size'])
        offset=tmp.stat().st_size if tmp.exists() else 0
        print(offset,flush=True)
        with tmp.open('ab') as f:
            while True:
                chunk=sys.stdin.buffer.read(2**20)
                if not chunk:break
                check(f.tell()+len(chunk)<=e['size'])
                f.write(chunk)
                if f.tell()%(16*2**20)==0:
                    f.flush()
                    os.fsync(f.fileno())
                    os.posix_fadvise(f.fileno(),0,f.tell(),os.POSIX_FADV_DONTNEED)
            f.flush()
            os.fsync(f.fileno())
        if tmp.stat().st_size==e['size']:
            check(digest(tmp,e))
            os.link(tmp,p)
            tmp.unlink()
        else:
            sys.exit(3)
"""
def helper(name=None):
    cmd=DESKTOP+["run","--rm","--memory=128m","--memory-swap=128m","--cpus=0.5","--pull=never","--network=none","--read-only","--cap-drop=ALL",
                 "--security-opt=no-new-privileges","--mount","type=volume,source="+VOLUME+",target=/cache"+("" if name else ",readonly")]
    if name:
        cmd+=["-i"]
    cmd+=[IMAGE,"python","-I","-B","-u","-c",STORE,json.dumps(MODEL,separators=(',',':'))]
    return cmd+([name] if name else [])
def fetch(e,assets):
    name=e["name"]
    print("staging",name,"free",space(),flush=True)
    import uuid
    worker="rg-stage-"+uuid.uuid4().hex
    cmd=helper(name)
    cmd[len(DESKTOP)+1:len(DESKTOP)+1]=["--name",worker]
    proc=sp.Popen(cmd,stdin=sp.PIPE,stdout=sp.PIPE)
    try:
        pos=proc.stdout.readline().strip()
        if pos==b"cached":
            require(proc.wait(timeout=20)==0,"cached verification failure")
            return
        pos=int(pos)
        require(0<=pos<=e['size'],'invalid position')
        while pos<e['size']:
            space()
            end=min(e['size'],pos+128*2**20)-1
            if 'sha256' in e:
                url='https://huggingface.co/'+MODEL['name']+'/resolve/'+MODEL['revision']+'/'+name
                req=Request(url,headers={"Range":f"bytes={pos}-{end}"})
                f=urlopen(req,timeout=90)
                require(f.status==206 and f.headers.get('Content-Range')==f"bytes {pos}-{end}/{e['size']}",'bad range')
            else:
                f=(assets/name).open("rb")
                f.seek(pos)
            with f:
                while pos<=end:
                    block=f.read(min(2**20,end+1-pos))
                    require(block,'short read')
                    proc.stdin.write(block)
                    pos+=len(block)
            if pos%(512*2**20)==0 or pos==e['size']:
                print(name,pos,"free",space(),flush=True)
    finally:
        try:proc.stdin.close()
        finally:
            try:code=proc.wait(timeout=600)
            except sp.TimeoutExpired:
                sp.run(DESKTOP+["stop","--timeout","5",worker],timeout=30,check=True)
                raise RuntimeError("staging helper timeout") from None
    require(code==0,"write verification failed")
def run(assets,verify):
    space()
    require(docker('context','inspect','desktop-linux','--format','{{.Endpoints.docker.Host}}')=='npipe:////./pipe/dockerDesktopLinuxEngine','local desktop required')
    require(docker('info','--format','{{.OperatingSystem}}')=='Docker Desktop','local daemon required')
    require(MODEL['revision']=='a09a35458c702b33eeacc393d103063234e8bc28' and MODEL['name']=='Qwen/Qwen2.5-7B-Instruct','model')
    require(len(MODEL['files'])==12 and all(Path(e["name"]).name==e["name"] and "/" not in e["name"] for e in MODEL['files']),'input names')
    if VOLUME not in docker('volume','ls','-q').splitlines():
        require(not verify,"model volume absent")
        space()
        docker('volume','create','--label','rg.model='+MODEL['revision'],VOLUME)
    v=json.loads(docker("volume","inspect",VOLUME))[0]
    require(v['Driver']=='local' and not v.get('Options') and v['Labels'].get('rg.model')==MODEL['revision'],'foreign volume')
    if not verify:
        for e in sorted(MODEL['files'],key=lambda x:x['size']):
            for i in range(3):
                try:
                    fetch(e,assets)
                    break
                except (OSError,ValueError) as err:
                    print("interrupted",type(err).__name__,flush=True)
                    if i==2: raise RuntimeError("staging failed") from None
                    time.sleep(2)
    space()
    sp.run(helper(),check=True)
    print("verified model",MODEL["revision"],sum(x["size"] for x in MODEL["files"]))
if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument('assets',type=Path)
    cli.add_argument('--verify-only',action='store_true')
    a=cli.parse_args()
    run(a.assets,a.verify_only)
