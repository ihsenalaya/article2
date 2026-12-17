"""One local rehearsal per fresh workspace. Never contacts a cloud control plane."""
import argparse,sys,time,subprocess as sp,os,json,tempfile,shutil,secrets
from pathlib import Path
from lab import name as local_cluster,init,lock,local,owner,close,build,deploy,root,write,check,record
from exercise import execute,logs
from resilience import verify
from analysis import audit
def expired(start,now,wall,deadline,maximum):
    return now<start or now-start>=maximum or wall>=deadline
def watch(path):
    with open(path) as f:q=json.load(f)
    while True:
        if Path('released').exists():return
        if expired(q['mono'],time.monotonic(),time.time(),q['deadline'],q['maximum']):
            if owner.exists() and local()==q['owner']:close()
            return
        time.sleep(2)
def run(out):
    check(not out.exists() and not Path('reserved').exists(),'do not reissue')
    Path('reserved').touch(exist_ok=False)
    start=time.monotonic()
    stop=time.time()+1800
    child=None
    init()
    try:
        lock()
        write('lease.json',dict(mono=start,deadline=stop,maximum=1800,owner=local()))
        child=sp.Popen([sys.executable,'-B',__file__,'--watch','lease.json'],start_new_session=os.name!='nt')
        build()
        deploy()
        check(not expired(start,time.monotonic(),time.time(),stop-1200,600),'insufficient time')
        execute(out)
        logs(out)
        verify(out)
        record()
        write(out/'final-pods.json',json.loads(Path('pods.json').read_bytes()))
        print(audit(out))
    finally:
        try:
            if out.exists() and owner.exists():logs(out)
        finally:
            if owner.exists():close()
            if out.exists():
                write(out/'closure.json',dict(kind_removed=True,cluster=local_cluster,utc_ns=time.time_ns()))
            Path('released').touch()
            if child:child.wait(timeout=10)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--watch')
    p.add_argument('--out',type=Path)
    a=p.parse_args()
    if a.watch:watch(a.watch)
    elif a.out:run(a.out.resolve())
    else:p.error('use --out with a new directory')
