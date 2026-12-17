"""Offline S2 challenge builder. No API connection or deployment."""
import re
def build(name,trial,images):
    if not re.fullmatch(r'rgs-check-[0-9a-f]{12}',name) or not re.fullmatch('[a-f0-9]{32}',trial):
        raise ValueError('only a dedicated SC09 fixture')
    worker='runtimeguard-worker-a'
    pilot='10.44.1.30'
    ns='run-'+name
    arm='baseline'
    case='S2'
    fixture=dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=worker,restartPolicy='Never',automountServiceAccountToken=False,
        terminationGracePeriodSeconds=1,activeDeadlineSeconds=155,
        containers=[dict(name='probe',image=images['common-probe'],imagePullPolicy='Never',command=['/probe'],
        env=[dict(name='GODEBUG',value='asyncpreemptoff=1'),dict(name='RG_S_TRIAL',value=trial),dict(name='RG_S_PILOT',value=pilot)])]))
    if arm=='revision':fixture['spec']['runtimeClassName']='rgstartup'
    if case=='S2':
        resources=[dict(apiVersion='rbac.authorization.k8s.io/v1',kind='Role',metadata=dict(name=name,namespace=ns),
           rules=[dict(apiGroups=['aiops.imperium.io'],resources=['runtimesecuritypolicies'],resourceNames=[name],verbs=['get'])]),
           dict(apiVersion='rbac.authorization.k8s.io/v1',kind='RoleBinding',metadata=dict(name=name,namespace=ns),
           subjects=[dict(kind='ServiceAccount',name='default',namespace=ns)],roleRef=dict(kind='Role',apiGroup='rbac.authorization.k8s.io',name=name))]
        paths=[dict(serviceAccountToken=dict(path='token',expirationSeconds=3600)),
               dict(configMap=dict(name='kube-root-ca.crt',items=[dict(key='ca.crt',path='ca.crt')]))]
        fixture['spec'].update(volumes=[dict(name='credentials',projected=dict(sources=paths)),dict(name='work',emptyDir={})],
           initContainers=[dict(name='launcher',image=images[arm+'-runtime-guard-launcher'],imagePullPolicy='Never',
            command=['/runtime-guard-launcher'],args=['--policy-name='+name,'--policy-namespace='+ns,'--poll-interval=100ms','--timeout=90s','--hold=0s','--ready-file=/shared/ready'],
            volumeMounts=[dict(name='credentials',mountPath='/var/run/secrets/kubernetes.io/serviceaccount',readOnly=True),dict(name='work',mountPath='/shared')])])
    return fixture,resources
