"""Read-only decoder for a narrowly scoped Kubernetes SC09 audit source.
No credentials, request bodies or arbitrary annotations leave the decoder.
"""
import re, json, hashlib
from datetime import datetime
from pathlib import Path
KEY='runtime-guard.ai/enforcement-ready-at'
def need(b,why):
    if not b: raise ValueError(why)
def scope(names):
    need(0<len(names)<=12 and len(names)==len(set(names)),'fixture count')
    need(all(re.fullmatch(r'rgs-check-[0-9a-f]{12}',n) for n in names),'non-qualification target')
    return ['run-'+n for n in names]
def policy(names,actor):
    need(re.fullmatch(r'system:serviceaccount:runtime-guard-agent-system:[a-z0-9-]+',actor),'unscoped writer')
    return dict(apiVersion='audit.k8s.io/v1',kind='Policy',omitStages=['RequestReceived','ResponseStarted'],
        omitManagedFields=True,rules=[dict(level='RequestResponse',verbs=['update'],users=[actor],
        namespaces=scope(names),resources=[dict(group='',resources=['pods'])]),dict(level='None')])
def stamp(text):
    need(text.endswith('Z'),'UTC')
    return datetime.fromisoformat(text[:-1]+'+00:00')
def decode(raw,context,observer_ns):
    e=json.loads(raw)
    name=context['name'];ns,=scope([name])
    uid=context['uid']
    need(uid and observer_ns>0,'unbound read')
    ref=e['objectRef']
    need(e['kind']=='Event' and e['apiVersion']=='audit.k8s.io/v1' and e['level']=='RequestResponse','audit level')
    need(e['stage']=='ResponseComplete' and e['verb']=='update' and not e.get('impersonatedUser'),'not direct update')
    need(ref['resource']=='pods' and not ref.get('apiGroup') and not ref.get('subresource') and
         ref['name']==name and ref['namespace']==ns,'wrong object')
    need(e['requestURI'].split('?')[0]==f'/api/v1/namespaces/{ns}/pods/{name}' and 'dryRun' not in e['requestURI'],'request URI')
    user=e['user']
    need(user['username']==context['principal'] and context['agent_uid'] and
         user['extra']['authentication.kubernetes.io/pod-uid']==[context['agent_uid']],'unbound agent')
    def target(obj):
        m=obj['metadata']
        need(obj['kind']=='Pod' and m['name']==name and m['namespace']==ns and m['uid']==uid,'changed target')
        need(int(m['resourceVersion'])>0 and m['annotations'].get(KEY),'ready annotation')
        return m['resourceVersion'],m['annotations'][KEY]
    request_rv,ready=target(e['requestObject'])
    code=e['responseStatus']['code']
    need(code in (200,409) and e['auditID'] and stamp(e['stageTimestamp'])>=stamp(e['requestReceivedTimestamp']),'response')
    row=dict(audit_id=e['auditID'],actor=user['username'],agent_uid=context['agent_uid'],uid=uid,name=name,namespace=ns,
        resource='pods',verb='update',stage=e['stage'],observer_ns=observer_ns,code=code,request_rv=request_rv,
        attempted_ready=ready,received=e['requestReceivedTimestamp'],completed=e['stageTimestamp'],sha256=hashlib.sha256(raw).hexdigest())
    if code==409:
        need(e['responseStatus']['reason']=='Conflict' and 'object has been modified' in e['responseStatus']['message'],'other 409')
    else:
        rv,value=target(e['responseObject'])
        need(int(rv)>int(request_rv) and ready==value,'unconfirmed annotation')
        row.update(rv=rv,ready=value)
    return row
def validate_pair(a,b,read):
    need(a['code']==409 and b['code']==200 and a['audit_id']!=b['audit_id'],'not a retry')
    need(all(a[k]==b[k] for k in ('uid','name','namespace','agent_uid','actor')),'different identity')
    need(a['observer_ns']<read['observer_ns']<b['observer_ns'] and stamp(a['completed'])<stamp(b['received']),'order')
    need(read['uid']==a['uid'] and int(a['request_rv'])<int(read['rv'])<=int(b['request_rv'])<int(b['rv']),'RV order')
    need(read.get('ready')!=b['ready'],'already present')
    return True
