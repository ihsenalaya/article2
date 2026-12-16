from diagnostic import *
from launch import stage,u
from audit_setup import live
from audit_restore import restore
from policy_s import clean_snapshot,continuity
from arm_scope import commit
from stimulus import window
def publish(key):
    sp.run(['bash',private/'checkpoint.sh',key],check=True)
def run():
    assert not (here/'ledger.jsonl').exists()
    check_clock(private)
    live()
    stage('audit-online')
    send(PILOT,private/'metadata',base+'/metadata')
    send(PILOT,frozen/'tools/receiver.py',base+'/receiver.py')
    select('baseline')
    stage('baseline')
    for mode in ('disappearance','retry'):
        # Charge previous qualification attempts to the same allowance, rounded up.
        t0=time.monotonic()-{'disappearance':440,'retry':225}[mode]
        for i,(po,rbac) in enumerate(get(private/'fixtures.json')[mode]):
            check_clock(private)
            scheduled(mode,t0,time.monotonic(),i)
            window(po,mode)
            try:
                d=acquire(mode,i,po,rbac)
                uid=get(d/'initial.json')['uid']
                from correlation import certify
                outcome=certify(d,mode)
                write(d/'outcome.json',dict(mode=mode,uid=uid,result=outcome))
                filter_trace(d)
                if outcome=='confirmed':
                    assert time.monotonic()-t0<=SPEC[mode][1]
                    d.rename(d.parent/mode)
                print(mode,outcome,flush=True)
                publish('SC09 '+mode+' '+str(i+1))
                if outcome=='confirmed':break
            except BaseException:
                d=here/'challenges'/po['metadata']['name']
                if d.exists():filter_trace(d)
                raise
        else:raise ValueError('SC09 '+mode+' not established')
    restore()
    stage('api-restored')
if __name__=='__main__':run()
