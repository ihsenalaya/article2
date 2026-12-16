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
    from bridge import bind
    bind(r,t)
    commit(r/'participants',dict(owner=os.getppid(),child=os.getpid()))
    for _ in range(60):
        if (r/'backup-bound').exists() and (r/'outer-bound').exists():break
        time.sleep(1)
    assert get(r/'backup-bound')['lease']==get(r/'outer-bound')['lease']==t['reservation_id']
    assert (r/'outer-bound').stat().st_mtime>time.time()-65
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
    subprocess.run(['bash',r/'checkpoint.sh','enrolled before controls'],check=True)
    for k in ['qualification','measurement']:
        check_clock(r)
        subprocess.run([sys.executable,'-Bu',str(u/(k+'_live.py'))],check=True,cwd=x)
        stage(k)
def main():
    from allowance import reserve
    from archive_check import exercise
    from reservation import elapsed_s,duration_s,clocks
    from controller import sha
    assert __debug__ and r.name==x.name==ID and (r/'approved').read_text().strip()==ID
    assert all(not (r/k).exists() for k in ('epoch','finished','owner.json','reservation.json'))
    assert not (x/'ledger.jsonl').exists() and not (x/'HOLD.json').exists()
    assert sha(r/'metadata')==get(u/'inputs.json')['metadata_sha256']
    assert (r/'latest').is_file() and 0<=time.time()-int((r/'latest').read_text())<2700
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=x,text=True).strip()==(r/'published').read_text().splitlines()[-1].split()[1]
    for folder in (u,x.parents[2]/'protocol'/ID,Path(os.environ['B'])):
        subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=folder,check=True)
    for name,digest in get(x.parents[2]/'protocol'/ID/'checks/generated.json').items():
        assert sha(x/name)==digest,name
    print(exercise(r),flush=True)
    roles=list(ROLES)+['runtimeguard-worker-b']
    views=parallel(p.instance_view,roles)
    assert all(v=='PowerState/deallocated' for v in views.values())
    commit(r/'before.json',dict(utc=utc(),views=views))
    ids=identities(r.parent)
    require(parallel(p.identity,ROLES)==ids,'machine binding')
    prices=get(x/'prices.json')
    deadline=clocks.read_sample()['utc_ns']+21600*10**9
    t=ticket(prices,ids,approved_seconds=21600,compute_cap_usd='6.50',absolute_deadline_ns=deadline)
    require(elapsed_s(t)+13200<=duration_s(t),'insufficient preflight time')
    state=reserve(Path(os.environ['ALLOWANCE']),t['reservation_id'],'S',ROLES,prices,t['epoch'],21600,1800,13200)
    commit(r/'admission.json',state)
    commit(r/'reservation.json',t);commit(x/'reservation.json',t)
    (r/'epoch').write_text(str(t['epoch']))
    print('reserved',t['epoch'],flush=True)
    subprocess.run(['bash',r/'checkpoint.sh','lease recorded before dispatch'],check=True)
    try:guarded(t,p,[sys.executable,'-Bu',__file__,'child'],r.parent/'runtimeguard-s-supervisor.lock',poll=1,grace=15)
    finally:
        views=parallel(p.instance_view,roles)
        print('final views',views,flush=True)
        if all(v=='PowerState/deallocated' for v in views.values()) and not (r/'finished').exists():
            commit(r/'finished',dict(utc=utc(),views=views))
if __name__=='__main__':
    if len(sys.argv)>1:child()
    else:
        from supervisor import locked
        with locked(r/'singleton.lock'):main()
