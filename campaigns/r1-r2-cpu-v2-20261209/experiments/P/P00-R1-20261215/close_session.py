"""Close a completed session, restore the original workload settings and check release readiness."""
from orchestrate import *
from hygiene import idle,empty
from enroll import ds,op,parts,inspect
from qualify import wait_for

def restore(resource,old):
    flags,obj=parts(resource)
    live=json.loads(kub(f'{flags} get {obj} -ojson'))
    previous=json.loads(live['metadata']['annotations']['kubectl.kubernetes.io/last-applied-configuration'])
    current,original=[item['spec']['template']['spec']['containers'][0] for item in (live,previous)]
    assert current['name']==original['name']
    pinned=next(v['value'] for v in original['env'] if v['name']=='AGENT_IMAGE_DIGEST')
    key='agent' if resource==ds else 'manager'
    assert pinned==old['agent'] and original['image']==old[key]
    assert current['image'] in (images[key],old[key])
    assert next(v['value'] for v in current['env'] if v['name']=='AGENT_IMAGE_DIGEST') in (images['agent'],old['agent'])
    delta=dict(name=current['name'],image=original['image'],args=original.get('args'),
               env=[dict(name='AGENT_IMAGE_DIGEST',value=pinned)])
    patch=dict(spec=dict(template=dict(spec=dict(containers=[delta]))))
    kub(f'{flags} patch {obj} --type=strategic --patch-file=/dev/stdin',json.dumps(patch).encode())
    kub(f'{flags} rollout status {obj} --timeout=75s')
    restored=json.loads(kub(f'{flags} get {obj} -ojson'))['spec']['template']['spec']['containers'][0]
    assert restored.get('args')==original.get('args') and restored['image']==original['image']
    assert next(v['value'] for v in restored['env'] if v['name']=='AGENT_IMAGE_DIGEST')==pinned

if __name__=='__main__':
    rows=list(csv.DictReader((frozen/'slots.csv').open()))
    assert len(rows)==40
    for row in rows:
        sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=here/'records'/row['slot'],check=True)
    wait_for(idle,25,'unretired workload')
    old=json.loads((here.parents[2]/'qcpu/images.json').read_text())
    for resource in [ds,op]:restore(resource,old)
    images.update(old)
    time.sleep(4)
    state=inspect()
    assert idle() and empty(state['maps'])
    write(private/'restored.json',state)
    print('QCPU settings restored, worker A rules empty, no test Pods or policies',flush=True)
