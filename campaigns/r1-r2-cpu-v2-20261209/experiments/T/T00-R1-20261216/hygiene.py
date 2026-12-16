"""Read-only checks around every pilot and formal trial. Never repair in place."""
from orchestrate import *
from qualify import wait_for

def empty(snap):
    return not any(snap['data'][k] for k in ('net_rules','file_rules','exec_rules'))

def idle(host=worker):
    pods=kub('get pods -A --field-selector spec.nodeName='+host+' -o name').decode().splitlines()
    return not kub('get runtimesecuritypolicies -A -o name').strip() and not any(p.startswith('pod/rgp-') for p in pods)

def identity(host=worker):
    items=json.loads(kub('-n runtime-guard-agent-system get pods --field-selector spec.nodeName='+host+' -ojson'))['items']
    pod,=[p for p in items if p['metadata']['name'].startswith('runtime-guard-agent-'+host[-1]+'-')]
    c=pod['status']['containerStatuses'][0]
    return dict(uid=pod['metadata']['uid'],container=c['containerID'],image=c['imageID'],ready=c['ready'],
                restarts=c['restartCount'],started=c['state']['running']['startedAt'])

def boundary(slot,phase,name=None):
    path=here/'between'
    path.mkdir(exist_ok=True)
    label=path/(slot+'-'+phase+'.json')
    assert not label.exists()
    started=time.time_ns()
    wait_for(idle,25,'lab is still occupied')
    if phase=='after':
        assert name
        # Wait for deletion and two full agent poll periods before one read.
        wait_for(lambda: not kub('get namespace run-'+name+' --ignore-not-found -o name').strip(),35,'namespace still present')
        time.sleep(2.1)
        directory=here/('calibration' if slot.startswith('check-') else 'records')/slot
        command='-n aiops-system get runtimeplacementevidence '+name+' --ignore-not-found'
        report=kub(command+' -o json')
        if report:
            assert json.loads(report)['status']['podUID']==json.loads((directory/'pod-before.json').read_bytes())['uid']
            write(path/(slot+'-last.json'),report)
            kub('-n aiops-system delete runtimeplacementevidence '+name+' --ignore-not-found --wait=true --timeout=10s')
        assert not kub(command+' -o name').strip(),'report still present'
    snap=snapshot([])
    meta=identity()
    ntp={role:ssh(host,'timedatectl show -p NTPSynchronized --value').stdout.decode().strip()
         for role,host in [('pilot',PILOT),('worker',worker)]}
    state=dict(slot=slot,phase=phase,name=name,start_utc_ns=started,utc_ns=time.time_ns(),
               idle=True,snapshot=snap,agent=meta,signer=identity(WORKERS[1]),ntp=ntp)
    write(label,state)
    if name:
        logs=kub('-n runtime-guard-agent-system logs daemonset/runtime-guard-agent-a --since=180s')
        write(path/(slot+'-teardown.txt'),b''.join(line for line in logs.splitlines(True) if name.encode() in line))
    ref=json.loads((here/'enrolled.json').read_text())
    assert empty(snap),'residual rules in '+str(label)
    assert all([int(v,0) for v in row['value']]==[1,0,0,0,0,0,1,0] for row in snap['data']['all_configs']),'active grant in idle config'
    assert state["signer"]==ref["signer"] and state["signer"]["restarts"]==0
    assert meta==ref['agent'] and meta['image']==images['agent'] and meta['ready'] and meta['restarts']==0
    assert all(snap[k]==ref['maps'][k] for k in ('maps','hooks','boot'))
    assert set(ntp.values())=={'yes'}
    return state
