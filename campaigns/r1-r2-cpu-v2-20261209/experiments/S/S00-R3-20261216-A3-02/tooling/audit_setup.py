from audit_restore import *
from sc09_source import policy
from qualification import dedicated
from setup import images,worker
import yaml,base64
actor='system:serviceaccount:runtime-guard-agent-system:runtime-guard-agent'
u=Path(os.environ['U'])
def generate():
    data={mode:[dedicated(mode,images) for _ in range(k)] for mode,k in [('disappearance',3),('retry',6)]}
    names=[obj['metadata']['name'] for group in data.values() for obj,rbac in group]
    pol=policy(names,actor)
    init=(r/'api.initial').read_bytes()
    obj=yaml.safe_load(init)
    cont,=obj['spec']['containers']
    assert cont['name']=='kube-apiserver' and not any('--audit-' in c for c in cont['command'])
    assert not any(v['name'].startswith('sc09') for v in obj['spec']['volumes'])
    for k,target,typ,ro in [('policy','policy.json','File',True),('log','events','Directory',False)]:
        path=hostdir+'/'+target
        obj['spec']['volumes'].append(dict(name='sc09-'+k,hostPath=dict(path=path,type=typ)))
        cont['volumeMounts'].append(dict(name='sc09-'+k,mountPath=path,readOnly=ro))
    cont['command'].extend(['--audit-policy-file='+hostdir+'/policy.json','--audit-log-path='+hostdir+'/events/api.log',
        '--audit-log-mode=blocking','--audit-log-maxsize=32','--audit-log-maxbackup=1'])
    manifest=yaml.safe_dump(obj,sort_keys=False).encode()
    assert yaml.safe_load(manifest)==obj
    commit(r/'audit-input.json',dict(initial=sha256(init).hexdigest(),manifest=base64.b64encode(manifest).decode(),policy=pol))
    commit(r/'fixtures.json',data)
    commit(x/'audit-scope.json',dict(original=sha256(init).hexdigest(),temporary=sha256(manifest).hexdigest(),policy=pol))
def live():
    from reservation import check_clock
    assert check_clock(r)<6000
    assert (x/'controls/sc08/check.json').exists()
    scope=get(x/'audit-scope.json')
    assert not (r/'audit-staging').exists()
    assert (r/'api.initial').read_bytes()==ssh(CP,'sudo -n cat '+src).stdout
    assert ssh(CP,'sudo -n test ! -e '+hostdir).returncode==0
    before=prior()
    helper='/etc/kubernetes/.rg-sc09-s00-r3-a3.py'
    ssh(CP,'sudo -n sh -c "set -Ce; umask 077; cat > '+helper+'"',body=(u/'audit_host.py').read_bytes())
    commit(r/'audit-staging',dict(reservation_id=get(r/'reservation.json')['reservation_id']))
    ssh(CP,'sudo -n python3 -B '+helper+' install',body=(r/'audit-input.json').read_bytes())
    changed=ready(scope['temporary'],before)
    assert ssh(CP,'sudo -n test -f '+hostdir+'/events/api.log').returncode==0
    commit(r/'api-active.json',dict(container=changed,utc=utc()))
if __name__=='__main__':generate()
