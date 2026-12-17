"""Read-only pre-admission checks for a newly created S namespace."""
import json,re,time

def ready(kub,ns,launcher,*,clock=time.monotonic_ns,pause=time.sleep):
    if not re.fullmatch(r'run-rgs-[a-z0-9-]+',ns) or type(launcher) is not bool:
        raise ValueError('namespace scope')
    started=clock()
    until=started+15_000_000_000
    items=[('serviceaccount','default','ServiceAccount')]
    if launcher:items.append(('configmap','kube-root-ca.crt','ConfigMap'))
    reads=0
    while clock()<until:
        found={}
        for resource,name,kind in items:
            if clock()>=until:break
            data=kub('-n',ns,'get',resource,name,'--ignore-not-found','--request-timeout=3s','-ojson')
            reads+=1
            if not data.strip():break
            obj=json.loads(data)
            if obj.get('kind')=='List' and obj.get('items')==[]:break
            meta=obj['metadata']
            if (obj['kind'],meta['namespace'],meta['name'])!=(kind,ns,name) or meta.get('deletionTimestamp'):
                raise ValueError('wrong namespace prerequisite')
            if not meta.get('uid') or not meta.get('resourceVersion'):
                raise ValueError('missing prerequisite identity')
            if kind=='ConfigMap' and not obj.get('data',{}).get('ca.crt','').strip():break
            found[resource]=dict(name=name,uid=meta['uid'],resourceVersion=meta['resourceVersion'])
        end=clock()
        if end>=until:break
        if len(found)==len(items):
            return dict(namespace=ns,launcher=launcher,objects=found,reads=reads,elapsed_ns=end-started)
        pause(.15)
    raise RuntimeError('namespace prerequisites not ready before admission')
