"""Neither an absent state nor a provisioning state acknowledges a requested power transition."""
import time
def state(values):
    if not values:return None
    if len(values)!=1 or not values[0].startswith('PowerState/'):raise ValueError('inconsistent instance view')
    return values[0]
def await_all(fetch,record,*,clock=time.monotonic,pause=time.sleep,timeout=185):
    start=clock()
    while clock()-start<timeout:
        sample=fetch()
        record(sample)
        if sample and all(v=='PowerState/running' for v in sample.values()):return sample
        pause(3)
    raise TimeoutError('no complete running observation before deadline')
