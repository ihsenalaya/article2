"""One-shot private restoration after acquisition is stopped. No deployment at import."""
import os,sys,json,time,subprocess
from pathlib import Path
from arm_scope import Provider,commit,get,require,ID
from policy_s import clean_snapshot

def validate_state(state):
    require(state['initial'] and state['initial']==state['current'],'containerd config drift')
    for k in ('agent_restored','manager_restored','service_active','audit_restored'):
        require(state[k] is True,k)
    require(state['runtimeclass'] is False,'runtimeclass remains')
    clean_snapshot(state['maps'])
    return state

def run():
    from setup import here,private,restore,ssh,worker,kub,ds,op,rg_clean,identity,original
    require(here.name==private.name==ID and here.resolve()==Path.cwd(),'wrong session')
    p=Provider(private);token=p.owner();p.reserved(token)
    require(get(private/'releasing')['reservation_id']==token,'release not requested')
    require(all(p.identity(r)==v for r,v in p.reserved(token).items()),'resource change')
    if (private/'restoration.json').exists():
        return validate_state(get(private/'restoration.json'))
    if (private/'audit-staging').exists():
        script=Path(__file__).with_name('audit_restore.py')
        require(script.is_file(),'missing audit rollback')
        subprocess.run([sys.executable,'-B',script],timeout=180,check=True)
        proof=get(private/'audit-restored.json')
        require(proof['reservation_id']==token and proof['original']==proof['current'] and proof['api_ready'],'API restoration')
    if not (private/'staging').exists():
        require(not (private/'host-owned').exists() and not (private/'rc-owned').exists(),'orphaned runtime')
        raise ValueError('worker staging never reached, no worker restoration evidence')
    cfg=get(private/'worker-before.json')
    require(cfg['reservation_id']==token,'wrong baseline')
    if not (here/'restored.json').exists():restore()
    now=ssh(worker,'sudo -n sha256sum /etc/containerd/config.toml').stdout.decode().split()[0]
    active=ssh(worker,'test ! -e /opt/rg-s && test ! -e /run/rg-s && systemctl is-active containerd').stdout.strip()==b'active'
    runtimeclass=bool(kub('get runtimeclass rgstartup --ignore-not-found -o name').strip())
    def template(resource):
        flags,name=resource.rsplit(' ',1)
        obj=json.loads(kub(flags+' get '+name+' -ojson'))
        return obj['spec']['template']['spec']
    agent=identity()
    require(not kub('get runtimesecuritypolicies -A -o name').strip(),'policies remain')
    proof=validate_state(dict(initial=cfg['config'],current=now,service_active=active,runtimeclass=runtimeclass,
        maps=rg_clean(),agent_restored=agent['ready'] and agent['image']==original['agent'] and template(ds)==cfg['agent'],
        manager_restored=template(op)==cfg['manager'],audit_restored=True,reservation_id=token))
    if not (here/'restore-check.json').exists():
        commit(here/'restore-check.json',dict(utc=time.time_ns(),clean=proof['maps'],runtime='active',runtimeclass=False,agent=agent))
    commit(private/'restoration.json',proof)
    return proof

def before():
    from setup import ssh,worker,kub,ds,op,private
    p=Provider(private);token=p.owner();p.reserved(token)
    def template(resource):
        flags,name=resource.rsplit(' ',1)
        return json.loads(kub(flags+' get '+name+' -ojson'))['spec']['template']['spec']
    cfg=ssh(worker,'sudo -n sha256sum /etc/containerd/config.toml').stdout.decode().split()[0]
    require(len(cfg)==64 and not (private/'releasing').exists(),'bad staging state')
    commit(private/'worker-before.json',dict(config=cfg,reservation_id=token,agent=template(ds),manager=template(op)))
    commit(private/'staging',dict(reservation_id=token))
if __name__=='__main__':run()
