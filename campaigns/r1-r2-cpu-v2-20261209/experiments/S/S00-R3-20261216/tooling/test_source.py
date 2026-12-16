from sc09_source import *
from copy import deepcopy
import unittest
ctx=dict(name='rgs-check-123456abcdef',uid='uid1',agent_uid='agent1',principal='system:serviceaccount:runtime-guard-agent-system:agent')
n=ctx['name'];ns='run-'+n
def event(ok):
    def pod(rv):
        return dict(kind='Pod',metadata=dict(namespace=ns,name=n,uid='uid1',resourceVersion=str(rv),annotations={KEY:'ready-value','ignored':'SENSITIVE'}))
    return dict(kind='Event',apiVersion='audit.k8s.io/v1',level='RequestResponse',objectRef=dict(name=n,namespace=ns,resource='pods'),
        stage='ResponseComplete',verb='update',requestURI='/api/v1/namespaces/'+ns+'/pods/'+n,
        user=dict(username=ctx['principal'],extra={'authentication.kubernetes.io/pod-uid':['agent1']}),
        requestObject=pod(15 if ok else 10),responseObject=pod(16) if ok else {},auditID=str(ok),
        requestReceivedTimestamp='2026-12-16T12:00:0'+('3' if ok else '1')+'Z',stageTimestamp='2026-12-16T12:00:0'+('4' if ok else '2')+'Z',
        responseStatus={'code':200} if ok else {'code':409,'reason':'Conflict','message':'object has been modified'})
def load(e,t=1):return decode(json.dumps(e).encode(),ctx,t)
class Audit(unittest.TestCase):
    def test_scoped(self):
        p=policy([n],ctx['principal']);self.assertEqual(p['rules'][0]['namespaces'],[ns])
        for bad in ([],[n,n],['SR3-001'],['*'],['default']):self.assertRaises(ValueError,policy,bad,ctx['principal'])
    def test_pair(self):
        a,b=load(event(False)),load(event(True),3)
        r=dict(observer_ns=2,uid='uid1',rv='12')
        self.assertTrue(validate_pair(a,b,r));self.assertNotIn('SENSITIVE',json.dumps([a,b]))
        for bad in (dict(observer_ns=4),dict(rv='10'),dict(rv='16'),dict(uid='other'),dict(ready='ready-value')):
            self.assertRaises(ValueError,validate_pair,a,b,r|bad)
        for bad in (dict(agent_uid='other'),dict(audit_id=a['audit_id']),dict(received=a['completed'])):
            self.assertRaises(ValueError,validate_pair,a,b|bad,r)
    def test_reject(self):
        for field,value in [('requestObject.metadata.uid','other'),('objectRef.subresource','status'),('objectRef.resource','secrets'),
                            ('user.username','other'),('requestURI','bad'),('responseObject.metadata.resourceVersion','15'),('level','Metadata'),
                            ('stage','RequestReceived'),('responseStatus.code',403),('impersonatedUser',{'username':'other'})]:
            e=event(True);obj=e;*path,k=field.split('.')
            for j in path:obj=obj[j]
            obj[k]=value
            self.assertRaises(ValueError,load,e)
if __name__=='__main__':unittest.main()
