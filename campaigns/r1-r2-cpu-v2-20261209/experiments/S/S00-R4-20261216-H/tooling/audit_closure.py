"""Verify retained audit transcripts and removal of the temporary control-plane configuration."""
from audit_restore import *
from controller import challenge
from policy_s import rows
from linkage import fields
def close():
    initial=get(x/'audit-scope.json')['original']
    restore()
    require(ssh(CP,'sudo -n sha256sum '+src).stdout.decode().split()[0]==initial,'manifest drift')
    require(kub('get --raw=/readyz').strip()==b'ok','API unavailable')
    archive=ssh(CP,'sudo -n cat '+hostdir+'/events/api.log').stdout
    store=r/'vault'/'api-complete.audit'
    if not store.exists():
        with store.open('xb') as f:f.write(archive);f.flush();os.fsync(f.fileno())
    require(store.read_bytes()==archive,'archive drift')
    obj=dict(restored=True,original=initial,api_ready=True,restored_utc=get(r/'audit-restored.json')['utc'],
        private_log_sha256=sha256(archive).hexdigest(),events=len(archive.splitlines()),cases={})
    for key in ['disappearance','retry']:
        d=x/'challenges'/key
        uid=challenge(d,key=='retry')
        m=get(d/'initial.json')
        raw=[line for line in archive.splitlines(keepends=True) if m['name'].encode() in line]
        retained=rows(d/'update-evidence.jsonl')
        require([sha256(line).hexdigest() for line in raw]==[e['sha256'] for e in retained],'API log mismatch')
        ev=rows(d/'trajectory.jsonl')
        obj['cases'][key]=dict(uid=uid,fixture=m['name'],agent_uid=get(d/'agent-before.json')['uid'],
            parent=ev[0]['leaf'],generation=ev[0]['generation'],code=ev[1]['code'],verified_updates=len(raw),
            matched=True,delay_ns=get(d/'after-delayed.json')['start']-get(d/'after.json')['end'],
            restarts=get(d/'agent-delayed.json')['restarts'],events=[e['kind'] for e in ev])
    if not (x/'audit-restored.json').exists():commit(x/'audit-restored.json',obj)
    require(get(x/'audit-restored.json')==obj,'restore proof drift')
    return obj
if __name__=='__main__':print(json.dumps(close(),indent=2))
