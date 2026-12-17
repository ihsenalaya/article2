"""Private cross-host exchange. No credentials in the bridge. No Azure operations here."""
import os,time,json,sys
from pathlib import Path
from policy_s import require,get
def send(directory,name,data):
    temp=directory/('.'+name+'.'+str(os.getpid()))
    dest=directory/name
    require(not dest.exists() and dest.parent==directory,'bridge file already present')
    with temp.open('x') as out:
        json.dump(data,out,sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    os.rename(temp,dest)
def bind(home,t):
    directory=Path(os.environ['OWNERBRIDGE'])
    info=get(directory/'enrollment.json')
    require(info['identities']==t['identities'] and info['id']==t['id'],'unbound enrollment')
    origin=t['clock_origin']
    key=t['reservation_id']
    v=dict(lease=key,identities=t['identities'],id=t['id'],deadline_ms=t['absolute_deadline_ns']//10**6,
           cutoff_tick=origin['tick_ns']//10**6+t['approved_seconds']*1000)
    send(directory,'lease.json',v)
    for _ in range(100):
        if (directory/'outer-bound').is_file():break
        time.sleep(.25)
    ack=get(directory/'outer-bound')
    require(ack['lease']==key and ack['pid']>0,'wrong external owner')
    send(home,'outer-bound',ack)
def claim(role,key,ident):
    directory=Path(os.environ['OWNERBRIDGE'])
    t=get(directory/'lease.json')
    require(role in t['identities'] and t['identities'][role]==ident and key==t['lease'],'foreign start')
    require(get(directory/'outer-bound')['lease']==key,'no independent guard')
    send(directory,role+'.'+key+'.claimed',dict(utc_ns=time.time_ns()))
def disarm(home):
    t=get(home/'reservation.json')
    done=get(home/'finished')
    roles=set(t['roles'])
    require(set(done['views'])>=roles and all(done['views'][k]=='PowerState/deallocated' for k in roles),'unconfirmed release')
    directory=Path(os.environ['OWNERBRIDGE'])
    require(get(directory/'lease.json')['lease']==t['reservation_id'],'unrelated lease')
    send(directory,'confirmed.json',dict(lease=t['reservation_id'],utc=done['utc']))
