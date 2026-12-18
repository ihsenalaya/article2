"""Run in the offline Python container with only the campaign ledger and lock files writable."""
import os,sys,fcntl,allowance,time,json

def send(obj):
    print(json.dumps(obj),flush=True)

def main():
    handshake=[]
    for f in ('supervisor','runtime','qualification'):
        h=open('/'+f,'a+')
        fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB)
        handshake.append(h)
    with allowance.locked('/ledger') as (state,_):
        if state['pending']:raise ValueError('occupied')
        send(state)
    for line in sys.stdin:
        data=json.loads(line)
        if data['cmd']=='claim':
            key=data['key']
            start=int(time.time())
            roles=allowance.ALLOWED if data['split'] else allowance.CORE
            send(allowance.reserve('/ledger',key,'E9P',roles,json.load(open('/code/prices.json')),start,
                                 data['seconds'],1200,900))
        elif data['cmd']=='release':
            assert key==data['key']
            send(allowance.release('/ledger',key,data['views'],data['exit'],time.time(),data['elapsed']))
            return
        else:raise ValueError('unknown action')
if __name__=='__main__':main()
