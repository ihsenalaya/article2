"""One session. Credentials and machine-specific transport live outside Git."""
from controller import *
from run import here,private,drive,send,PILOT,base
from protect import filter_trace
from verify import verify
from challenges import attempt
from controls import one
from reservation import ticket
def publish(root,name):
    assert root==here
    sp.run(['bash',private/'checkpoint.sh',name],check=True)
def reserve():
    assert not (private/'epoch').exists()
    assert (private/'approved').read_text().strip()==ID
    t=ticket(get(here/'prices.json'))
    write_new(private/'reservation.json',t)
    write_new(here/'reservation.json',t)
    with (private/'epoch').open('x') as out:print(t['epoch'],file=out)
    gate(here,private)
def controls():
    for key in ['sc02','sc03','sc04','sc08']:
        check_clock(private)
        one(key)
        filter_trace(here/'controls'/key)
        publish(here,key)
def conflicts():
    send(PILOT,private/'metadata',base+'/metadata')
    start=check_clock(private)
    for mode in ('disappearance','retry'):
        if (here/'challenges'/mode).exists():
            challenge(here/'challenges'/mode,mode=='retry')
            continue
        while True:
            require(check_clock(private)<min(4200,start+2200),'conflict window exhausted')
            passed=attempt(mode)
            publish(here,mode)
            if passed:break
def pilots():
    for i,(arm,case) in enumerate(PILOTS,1):
        key='pilot-%02d'%i
        drive(key,arm,case,True)
        d=here/'calibration'/key
        filter_trace(d)
        info=audit(d,private/'replay'/key,verify,dict(version=arm,condition=case),private)
        require(info['post_control'] and info['classification']!='inconclusive','pilot witness')
        publish(here,key)
if __name__=='__main__':
    action=sys.argv[1]
    if action=='reserve':reserve()
    elif action=='formal':
        require(check_clock(private)+145*60<16200,'formal budget')
        print('Formal calls',execute(here,private,publish))
    else:
        with lock(private.parent/'runtimeguard-s.lock'):
            gate(here,private)
            if action=='controls':controls()
            elif action=='conflicts':conflicts()
            elif action=='pilots':pilots()
            elif action=='freeze':freeze(here,private)
            else:raise ValueError(action)
