"""Public pre-admission evidence only. No cluster calls, secrets or S acquisition imports."""
import re
from evidence import check, data


def receipt(record,fixture,pod,launcher):
    names={'serviceaccount':'default'}
    if launcher:names['configmap']='kube-root-ca.crt'
    meta=fixture['metadata']
    spec=fixture['spec']
    ns=record['namespace']
    check(set(record)=={'namespace','launcher','objects','reads','elapsed_ns'},'namespace receipt schema')
    check(fixture['kind']=='Pod' and re.fullmatch('run-rgs-[a-z0-9-]+',ns)
          and ns==meta['namespace']==pod['namespace']=='run-'+pod['name']
          and pod['name']==meta['name'] and pod['uid'],'namespace binding')
    check(record['launcher'] is launcher and bool(spec.get('initContainers'))==launcher,'namespace launcher')
    check(spec.get('serviceAccountName','default')=='default' and spec['automountServiceAccountToken'] is False,
          'service account selection')
    objects=record['objects']
    check(set(objects)==set(names),'wrong prerequisite set')
    check(type(record['reads']) is int and record['reads']>=len(names) and type(record['elapsed_ns']) is int and
          0<=record['elapsed_ns']<15_000_000_000,'namespace admission budget')
    uids={pod['uid']}
    for kind,name in names.items():
        obj=objects[kind]
        check(set(obj)=={'name','uid','resourceVersion'} and obj['name']==name and
              all(type(obj[k]) is str and obj[k].strip() for k in ('uid','resourceVersion')) and
              obj['uid'] not in uids,'prerequisite identity')
        uids.add(obj['uid'])
    if launcher:
        init,=spec['initContainers']
        volume,=[v for v in spec['volumes'] if v['name']=='credentials']
        sources=volume['projected']['sources']
        check(sources==[dict(serviceAccountToken=dict(path='token',expirationSeconds=3600)),
                        dict(configMap=dict(name='kube-root-ca.crt',items=[dict(key='ca.crt',path='ca.crt')]))],
              'projected CA or token target')
        check(init['name']=='launcher' and
              any(m['name']=='credentials' and m['mountPath']=='/var/run/secrets/kubernetes.io/serviceaccount'
                  and m['readOnly'] is True for m in init['volumeMounts']),'credential projection')
    return dict(namespace=ns,pod_uid=pod['uid'],launcher=launcher,account_uid=objects['serviceaccount']['uid'],
                account_rv=objects['serviceaccount']['resourceVersion'],ca_uid=objects.get('configmap',{}).get('uid',''),
                ca_rv=objects.get('configmap',{}).get('resourceVersion',''),reads=record['reads'],elapsed_ns=record['elapsed_ns'])


def audit(registry,root,kind,slot,launcher):
    d=root/kind/slot
    proof=receipt(data(d/'namespace-ready.json'),data(d/'fixture.json'),data(d/'initial.json'),launcher)
    registry.unique('namespace',proof['namespace'])
    for k in ('pod_uid','account_uid','ca_uid'):
        if proof[k]:registry.unique('admission object',proof[k])
    registry.prerequisites.append(dict(series=root.name,group=kind,slot=slot,**proof))


def qualify(registry,root):
    for k in ('sc02','sc03','sc04','sc08'):
        audit(registry,root,'controls',k,False)
    for d in sorted((root/'challenges').iterdir()):
        if not d.is_dir():continue
        if d.name not in ('disappearance','retry') and not (d/'initial.json').exists():continue
        mode=data(d/'request.json')['mode']
        check(mode in ('disappearance','retry') and (d.name==mode or d.name.startswith('rgs-check-')),'challenge mode')
        audit(registry,root,'challenges',d.name,mode=='retry')
