from arm_scope import *
from qualify import ssh,kub,CP
from hashlib import sha256
r=Path(os.environ['R'])
x=Path(os.environ['X'])
hostdir='/etc/kubernetes/rg-sc09-s00-r3-a3'
src='/etc/kubernetes/manifests/kube-apiserver.yaml'
def ready(hash_value,oldid):
    for _ in range(60):
        try:
            if kub('get --raw=/readyz').strip()==b'ok':
                pod=json.loads(kub('-n kube-system get pod kube-apiserver-runtimeguard-control-plane -ojson'))
                s=pod['status']['containerStatuses'][0]
                if s['ready'] and s['containerID']!=oldid and ssh(CP,'sudo -n sha256sum '+src).stdout.decode().split()[0]==hash_value:
                    return s['containerID']
        except Exception:pass
        time.sleep(2)
    raise RuntimeError('API recovery unconfirmed')
def prior():
    return json.loads(kub('-n kube-system get pod kube-apiserver-runtimeguard-control-plane -ojson'))['status']['containerStatuses'][0]['containerID']
def restore():
    lease=get(r/'reservation.json')['reservation_id']
    assert get(r/'audit-staging')['reservation_id']==lease
    initial=sha256((r/'api.initial').read_bytes()).hexdigest()
    if (r/'audit-restored.json').exists():
        assert ssh(CP,'sudo -n sha256sum '+src).stdout.decode().split()[0]==initial
        return
    old=get(r/'api-active.json')['container'] if (r/'api-active.json').exists() else None
    if ssh(CP,'sudo -n sha256sum '+src).stdout.decode().split()[0]!=initial:
        ssh(CP,'sudo -n python3 -B '+hostdir+'/rollback.py restore')
    container=ready(initial,old)
    ssh(CP,'sudo -n systemctl stop rg-sc09-restore-s00-r3-a3.timer',check=False)
    commit(r/'audit-restored.json',dict(original=initial,current=initial,api_ready=True,reservation_id=lease,utc=utc()))
if __name__=='__main__':restore()
