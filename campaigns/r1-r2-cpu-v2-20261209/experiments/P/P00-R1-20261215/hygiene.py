"""Between slots only. Restrict cleanup to a dedicated idle lab and a single pinned agent."""
from orchestrate import *
from qualify import wait_for

def empty(snap):
    return not any(snap['data'][k] for k in ('net_rules','file_rules','exec_rules'))

def idle():
    pods=kub('get pods -A --field-selector spec.nodeName='+worker+' -o name').decode().splitlines()
    return not kub('get runtimesecuritypolicies -A -o name').strip() and not any(p.startswith('pod/rgp-') for p in pods)

def clean(slot):
    path=here/'between'
    path.mkdir(exist_ok=True)
    label=path/(slot+'-'+str(time.time_ns()))
    wait_for(idle,18,'lab is still occupied')
    before=snapshot([])
    state=dict(slot=slot,utc=time.time_ns(),before=before)
    if not empty(before):
        # No writes to individual kernel entries. Recreate only the dedicated agent after export.
        pods=json.loads(kub('get pods -A --field-selector spec.nodeName='+worker+' -ojson'))['items']
        assert all(p['metadata']['namespace'] in ('runtime-guard-agent-system','kube-system') for p in pods)
        item=json.loads(kub('-n runtime-guard-agent-system get ds runtime-guard-agent-a -ojson'))
        spec=item['spec']['template']['spec']
        assert spec['nodeSelector']['kubernetes.io/hostname']==worker and spec['containers'][0]['image']==images['agent']
        assert idle()
        print('Idle reset before',slot,flush=True)
        cmds='-n runtime-guard-agent-system rollout '
        kub(cmds+'restart daemonset/runtime-guard-agent-a')
        kub(cmds+'status daemonset/runtime-guard-agent-a --timeout=70s')
        time.sleep(2)
        def new_snapshot():
            try:
                s=snapshot([])
                if s['maps']!=before['maps'] and empty(s):return s
            except Exception:
                return None
        result=None
        for _ in range(10):
            result=new_snapshot()
            if result:break
            time.sleep(1)
        assert result and result['boot']==before['boot']
        state['after']=result
    state['end_utc']=time.time_ns()
    write(label.with_suffix('.json'),state)
    return state

if __name__=='__main__':clean(sys.argv[1])
