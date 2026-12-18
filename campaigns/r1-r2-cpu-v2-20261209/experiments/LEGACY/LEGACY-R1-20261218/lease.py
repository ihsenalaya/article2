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
    close_only=os.environ.get('LEGACY_CLOSE_ONLY')=='1'
    with allowance.locked('/ledger') as (state,_):
        pending=state['pending']
        if pending and not close_only:raise ValueError('occupied')
        if close_only and (not pending or pending['experiment']!='LEGACY'):
            raise ValueError('no pending LEGACY lease')
        key=pending['key'] if pending else None
        send(state)
    for line in sys.stdin:
        data=json.loads(line)
        if data['cmd']=='claim' and not close_only and key is None:
            key=data['key']
            start=int(time.time())
            roles=allowance.ALLOWED if data['split'] else allowance.CORE
            send(allowance.reserve('/ledger',key,'LEGACY',roles,json.load(open('/code/prices.json')),start,
                                 data['seconds'],1200,900))
        elif data['cmd']=='exit_clock' and key and key==data['key']:
            send({'exit': time.time()})
        elif data['cmd']=='release' and key and key==data['key']:
            confirmed=time.time()
            # Use this clock domain for both lease endpoints. If the original
            # supervisor was interrupted, count the whole interval as active.
            stop=data.get('exit')
            send(allowance.release('/ledger',key,data['views'],confirmed if stop is None else stop,
                                   confirmed,data['elapsed']))
            return
        else:raise ValueError('unknown action')
if __name__=='__main__':main()
