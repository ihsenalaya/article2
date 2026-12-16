"""Release-only sentinel. No fresh acquisition or staging."""
from launch import r,x,p,ROLES,get,time,parallel,commit,utc,os,require
from supervisor import locked
from reservation import uptime,current_boot
import signal
from pathlib import Path
def member(pid,script):
    f=Path('/proc')/str(pid)/'cmdline'
    try:return any(s.endswith(('/'+script).encode()) for s in f.read_bytes().split(b'\0'))
    except FileNotFoundError:return False
def main():
    for _ in range(600):
        if (r/'participants').exists():break
        if (r/'finished').exists():return
        time.sleep(1)
    participants=get(r/'participants')
    owner=participants['owner'];child=participants['child']
    t=get(r/'reservation.json');token=t['reservation_id']
    require(t['boot']==current_boot() and p.reserved(token)==t['identities'],'binding')
    require(member(owner,'launch.py') and member(child,'launch.py') and os.getpgid(child)==child,'owner not found')
    commit(r/'backup-bound',dict(utc=utc(),lease=token))
    while member(owner,'launch.py'):
        if (r/'finished').exists():return
        time.sleep(3)
    if (r/'finished').exists():return
    if member(child,'launch.py') and os.getpgid(child)==child:
        os.killpg(child,signal.SIGTERM)
        time.sleep(12)
        if member(child,'launch.py') and os.getpgid(child)==child:os.killpg(child,signal.SIGKILL)
    with locked(r/'singleton.lock'),locked(r.parent/'runtimeguard-s.lock'):
        if (r/'finished').exists():return
        require(p.reserved(token)==t['identities'],'lease replacement')
        p.release_gate(token)
        commit(r/'backup-needed',dict(utc=utc(),lease=token))
        try:
            if p.staged(token) and not (r/'restoration.json').exists():
                p.restore(token,timeout=650)
        finally:
            for _ in range(4):
                try:
                    parallel(lambda role:p.deallocate(token,role,t['identities'][role]),ROLES)
                    views=parallel(p.instance_view,ROLES)
                    p.save_views(token,views)
                    if all(v=='PowerState/deallocated' for v in views.values()):
                        commit(r/'finished',dict(utc=utc(),views=views));break
                except Exception as exc:print(utc(),type(exc).__name__,flush=True)
                time.sleep(5)
            else:raise RuntimeError('unconfirmed release')
if __name__=='__main__':
    with locked(r/'sentinel.lock'):main()
