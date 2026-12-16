"""Private, append-only reservation accounting. Pure CPU admission, no cloud credentials."""
from pathlib import Path
from decimal import Decimal
import fcntl, hashlib, json, os, re, time, math, contextlib

A='runtimeguard-worker-a'
B='runtimeguard-worker-b'
CORE={'runtimeguard-control-plane','runtimeguard-pilot',A}
ALLOWED=CORE|{B}
BOTH={'D1','E4','E9P'}
LINES=set('QCPU S S8 A3 R REXT D1 E2 V22 E3 E4 E5 E6 E78 B1 LEGACY E9P E9U E9E E9R F4 F1 HCPU'.split())
TOTAL=60*3600
ACTIVE=52*3600
BMAX=6*3600
CAP=Decimal('70')
def need(ok,msg):
    if not ok: raise ValueError(msg)
def rate(prices,roles):
    total=Decimal(0)
    for role in roles:
        sku='Standard_D8s_v7' if role in {A,B} else 'Standard_D4s_v7'
        p=prices[sku]['price']
        need((p['currencyCode'],p['armRegionName'],p['armSkuName'],p['unitOfMeasure'],p['type'])==
             ('USD','eastus2',sku,'1 Hour','Consumption') and p['productName'].endswith('Linux') and
             p['meterName']==sku,'unexpected meter')
        hourly=Decimal(str(p['unitPrice']))
        need(hourly.is_finite() and hourly>0,'unpriced')
        total+=hourly
    return total
def digest(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def totals(rows):
    t=busy=second=0
    spent=Decimal(0)
    prior='0'*64
    pending=None
    unique=set()
    last=0
    for row in rows:
        need(row['previous']==prior,'broken chain')
        prior=digest(row)
        k=row['key']
        if row['event']=='open':
            need(not pending and k not in unique and row['epoch']>=last,'overlap, replay or time inversion')
            unique.add(k)
            pending=row
        else:
            need(pending and pending['key']==k and row['event']=='released','release mismatch')
            need(set(pending['roles'])==set(row['views']) and set(row['views'].values())=={'PowerState/deallocated'},'release evidence')
            last=row['confirmed']
            elapsed=math.ceil(last-pending['epoch'])
            need(elapsed>=0 and 0<=row['exit_at']-pending['epoch']<=elapsed,'invalid interval')
            elapsed=max(elapsed,row['elapsed_s'])
            t+=elapsed
            busy+=math.ceil(row['exit_at']-pending['epoch'])
            if B in pending['roles']:second+=elapsed
            spent+=Decimal(pending['hourly'])*elapsed/3600
            pending=None
    return dict(seconds=t,active=busy,worker_b=second,usd=str(spent),pending=pending,chain=prior)
@contextlib.contextmanager
def locked(path):
    path=Path(path)
    with path.open('a+',encoding='utf8') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        f.seek(0)
        rows=[json.loads(line) for line in f]
        def add(row):
            state=totals(rows+[row])
            f.write(json.dumps(row,sort_keys=True)+'\n')
            f.flush()
            os.fsync(f.fileno())
            fd=os.open(path.parent,os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
            return state
        yield totals(rows),add
def reserve(path,key,experiment,roles,prices,epoch,horizon,exit_margin,unit_s,*,now=None):
    need(re.fullmatch('[a-zA-Z0-9_-]{12,100}',key) and experiment in LINES,'scope')
    need(set(roles)==CORE or (set(roles)==ALLOWED and experiment in BOTH),'role scope')
    need(len(roles)==len(set(roles)),'duplicate role')
    need(all(type(i)==int and i>0 for i in [epoch,horizon,exit_margin,unit_s]),'seconds')
    need(0<=((time.time() if now is None else now)-epoch)<5,'origin')
    need(exit_margin>=1200 and unit_s+exit_margin<=horizon,'indivisible unit/exit')
    hourly=rate(prices,roles)
    with locked(path) as (state,add):
        need(not state['pending'],'active lease')
        need(state['seconds']+horizon<=TOTAL and state['active']+horizon-exit_margin<=ACTIVE,'time allowance')
        need(B not in roles or state['worker_b']+horizon<=BMAX,'worker B limit')
        need(Decimal(state['usd'])+hourly*horizon/3600<=CAP,'USD limit')
        return add(dict(event='open',key=key,experiment=experiment,roles=sorted(roles),epoch=epoch,
                   deadline=epoch+horizon,start_cutoff=epoch+horizon-exit_margin,hourly=str(hourly),
                   unit_s=unit_s,previous=state['chain']))
def release(path,key,views,exit_at,confirmed,elapsed_s):
    need(math.isfinite(confirmed) and math.isfinite(exit_at) and 0<=elapsed_s and math.isfinite(elapsed_s),'times')
    with locked(path) as (state,add):
        return add(dict(event='released',key=key,views=views,exit_at=exit_at,confirmed=confirmed,
                   elapsed_s=math.ceil(elapsed_s),previous=state['chain']))
