"""Restore the original QCPU templates after export and preserve local identities."""
from enroll import *
from hygiene import idle,empty
if __name__=='__main__':
    wait_for(idle,25,'unretired workload')
    for resource in (ds,second,op):
        if (private/('original-'+resource.split('/')[-1]+'.json')).exists():update(resource,True)
    images.update(json.loads((here.parents[2]/'qcpu/images.json').read_text()))
    time.sleep(4)
    state=inspect()
    assert idle() and empty(state['maps'])
    write(private/'restored.json',state)
    print('QCPU settings restored')
