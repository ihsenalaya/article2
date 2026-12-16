from arm_scope import *
from lifecycle import guarded
from reservation import ticket
from controller import gate
import concurrent.futures as cf
r=Path(os.environ['R']); x=Path(os.environ['X']);u=Path(os.environ['U'])
p=Provider(r)
def stage(s):
    print(utc(),s,flush=True)
    commit(r/'steps'/(s+'.done'),dict(utc=utc()))
def parallel(f,roles):
    with cf.ThreadPoolExecutor(4) as pool:return dict(zip(roles,pool.map(f,roles)))
def child():
    t=get(r/'reservation.json')
    commit(r/'owner.json',t)
    (r/'watchdog-lease').write_text(t['reservation_id'])
    gate(x,r)
    stage('reservation')
    commit(r/'participants',dict(owner=os.getppid(),child=os.getpid()))
    for _ in range(60):
        if (r/'backup-bound').exists():break
        time.sleep(1)
    assert (r/'backup-bound').exists()
    print(parallel(lambda role:p.arm(role,'start',110),ROLES),flush=True)
    stage('requested')
    from views import await_all
    def record(values):
        require(set(values)==set(ROLES),'unknown role')
        with (r/'start-views.jsonl').open('a') as f:
            print(json.dumps(dict(utc=utc(),views=values)),file=f,flush=True)
            os.fsync(f.fileno())
    views=await_all(lambda:parallel(p.instance_view,ROLES),record)
    commit(r/'running.json',dict(utc=utc(),views=views))
    stage('running')
    from qualify import ssh,CP,WORKERS,PILOT
    def ready(role):
        for _ in range(28):
            try:
                if ssh(role,'hostname -s',timeout=10).stdout.decode().strip()==role:return True
            except Exception:pass
            time.sleep(3)
        raise RuntimeError(role+' unavailable')
    parallel(ready,ROLES)
    stage('ssh')
    from setup import inspect
    for _ in range(28):
        z=subprocess.run([r.parent/'admin','get','--raw=/readyz'],cwd=r.parent,capture_output=True,timeout=25)
        if z.returncode==0 and z.stdout.strip()==b'ok':break
        time.sleep(3)
    else:raise RuntimeError('API unavailable')
    subprocess.run([r.parent/'admin','wait','--for=condition=Ready','node/runtimeguard-control-plane','node/runtimeguard-worker-a','--timeout=120s'],cwd=r.parent,check=True)
    stage('api')
    m=ssh(CP,'sudo -n cat /etc/kubernetes/manifests/kube-apiserver.yaml').stdout
    with (r/'api.initial').open('xb') as f:f.write(m)
    print('audit flags',b'--audit-policy-file' in m,b'--audit-log-path' in m,flush=True)
    stage('manifest')
    from audit_setup import generate
    generate()
    for k in ['qualification','measurement']:
        while not (r/(k+'.ready')).exists():
            check_clock(r)
            if (r/'stop').exists():raise RuntimeError('controlled stop')
            time.sleep(1)
        subprocess.run([sys.executable,'-Bu',str(u/(k+'_live.py'))],check=True,cwd=x)
        stage(k)
def main():
    assert not (r/'epoch').exists() and (Path(os.environ['OLDPR'])/'finished').exists()
    roles=list(ROLES)+['runtimeguard-worker-b']
    views=parallel(p.instance_view,roles)
    assert all(v=='PowerState/deallocated' for v in views.values())
    commit(r/'before.json',dict(utc=utc(),views=views))
    prior=Path(os.environ['R1'])
    require((prior/'finished').exists() and (prior/'restoration.json').exists(),'previous owner active')
    require(not (Path(os.environ['X1'])/'ledger.jsonl').exists(),'formal reservation found')
    second=Path(os.environ['R2'])
    require((second/'finished').exists() and (second/'restoration.json').exists(),'A2 still active')
    require(not (Path(os.environ['X2'])/'ledger.jsonl').exists(),'A2 ledger')
    third=Path(os.environ['R3'])
    require((third/'finished').exists() and not (third/'staging').exists(),'A3 ownership')
    require(not (Path(os.environ['X3'])/'ledger.jsonl').exists(),'A3 reservation')
    t=get(prior/'reservation.json')|dict(id=ID)
    from reservation import current_boot,checked_rate,uptime
    require(t['identities']==identities(r.parent) and current_boot()==t['boot'],'lease identity')
    require(str(checked_rate(get(x/'prices.json')))==t['rate'],'price')
    require(max(time.time()-t['epoch'],(uptime()-t['initial_ns'])/1e9)<3300,'insufficient recovery time')
    require((x/'recovery.json').is_file() and (r/'latest').is_file(),'unconfirmed recovery')

    commit(r/'reservation.json',t);commit(x/'reservation.json',t)
    (r/'epoch').write_text(str(t['epoch']))
    print('reserved',t['epoch'],flush=True)
    try:guarded(t,p,[sys.executable,'-Bu',__file__,'child'],r.parent/'runtimeguard-s-supervisor.lock',poll=1,grace=15)
    finally:
        views=parallel(p.instance_view,roles)
        print('final views',views,flush=True)
        if all(v=='PowerState/deallocated' for v in views.values()):
            commit(r/'finished',dict(utc=utc(),views=views))
if __name__=='__main__':
    if len(sys.argv)>1:child()
    else:
        from supervisor import locked
        with locked(r/'singleton.lock'):main()
