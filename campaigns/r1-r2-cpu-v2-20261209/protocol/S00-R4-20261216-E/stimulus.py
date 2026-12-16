"""Diagnostic-only UID-scoped metadata schedule. No transport is installed here."""
import re
from policy_s import require
def window(fixture,mode):
    name=fixture['metadata']['name']
    require(re.fullmatch('rgs-check-[0-9a-f]{12}',name) and fixture['metadata']['namespace']=='run-'+name,'not a disposable fixture')
    spec=fixture['spec']
    require(spec['nodeName']=='runtimeguard-worker-a' and len(spec['containers'])==1 and spec['containers'][0]['name']=='probe','placement')
    if mode=='retry':
        launcher,=spec['initContainers']
        require(launcher['name']=='launcher' and '--hold=0s' in launcher['args'] and '--poll-interval=100ms' in launcher['args'],'launcher')
        # A first, transient parent can be retried while the Pod remains live.
        return 0,1.0,75
    require(mode=='disappearance' and not spec.get('initContainers'),'disappearance')
    return 11,15,300
def contend(fixture,mode,uid,created,observe,patch,clock,sleep):
    """created and clock are from the same API client. observe never sleeps in the Pod."""
    lo,hi,limit=window(fixture,mode)
    require(uid and clock()>=created,'fixture clock')
    n=0
    while n<limit and clock()-created<hi:
        state=observe()
        require(state['uid']==uid,'changed UID')
        if state['parent_annotation_conflict'] or state['retired']:break
        remaining=lo-(clock()-created)
        if remaining>0:
            sleep(min(remaining,.02))
            continue
        if clock()-created>=hi:break
        patch(dict(metadata=dict(uid=uid,annotations={'qualification.runtimeguard.local/tick':str(n)})))
        n+=1
        sleep(1/75)
    return n
