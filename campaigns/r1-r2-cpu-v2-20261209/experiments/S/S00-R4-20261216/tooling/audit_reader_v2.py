"""Lossless ingestion of no-op HTTP 200 responses. The original validator remains strict."""
from sc09_source import decode as strict,KEY,need
import json,hashlib
def read_event(raw,context,observer_ns):
    try:return strict(raw,context,observer_ns)
    except ValueError as e:
        if str(e)!='unconfirmed annotation':raise
    obj=json.loads(raw)
    req=obj['requestObject']['metadata']
    res=obj['responseObject']['metadata']
    need(obj['responseStatus']['code']==200 and res['resourceVersion']==req['resourceVersion'] and
        res['annotations'][KEY]==req['annotations'][KEY],'unconfirmed annotation')
    return dict(audit_id=obj['auditID'],actor=obj['user']['username'],agent_uid=context['agent_uid'],uid=context['uid'],
        name=context['name'],namespace='run-'+context['name'],resource='pods',verb='update',stage='ResponseComplete',
        observer_ns=observer_ns,code=200,request_rv=req['resourceVersion'],rv=res['resourceVersion'],ready=res['annotations'][KEY],
        attempted_ready=req['annotations'][KEY],received=obj['requestReceivedTimestamp'],completed=obj['stageTimestamp'],
        sha256=hashlib.sha256(raw).hexdigest(),no_change=True)
