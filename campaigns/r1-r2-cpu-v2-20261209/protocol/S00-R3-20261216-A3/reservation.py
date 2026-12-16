"""Fail-closed clocks and price checks for one S-R3 reservation. No Azure writes."""
import time,math,secrets
from decimal import Decimal
from datetime import datetime
from policy_s import ID,require,get,Path
LIMIT=21600
START_LIMIT=19800
BLOCK_SECONDS=300
ROLES={'runtimeguard-pilot':'Standard_D4s_v7','runtimeguard-control-plane':'Standard_D4s_v7','runtimeguard-worker-a':'Standard_D8s_v7'}
def current_boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def uptime():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
def checked_rate(rates):
    require(set(rates)==set(ROLES.values()),'wrong price scope')
    total=Decimal()
    for sku in ROLES.values():
        p=rates[sku]['price']
        require(p['currencyCode']=='USD' and p['armRegionName']=='eastus2' and p['armSkuName']==sku,'wrong price')
        require(p['unitOfMeasure']=='1 Hour' and p['type']=='Consumption','hourly consumption only')
        amount=Decimal(str(p['unitPrice']))
        require(amount.is_finite() and amount>0,'unpriced')
        total+=amount
    require(total*LIMIT<=Decimal('7')*3600,'proposed compute ceiling')
    return total
def ticket(rates,identities=None):
    return dict(id=ID,reservation_id=secrets.token_hex(16),identities=identities or {},epoch=int(time.time()),boot=current_boot(),initial_ns=uptime(),
        approved_seconds=LIMIT,compute_cap_usd=7,roles=ROLES,rate=str(checked_rate(rates)))
def validate(t):
    require(t['id']==ID and t['approved_seconds']==LIMIT and t['compute_cap_usd']==7,'reservation')
    require(t['roles']==ROLES and type(t['epoch']) is int and t['epoch']>0,'reservation scope')
    rate=Decimal(t['rate'])
    require(rate.is_finite() and 0<rate*LIMIT<=Decimal('7')*3600,'price ceiling')
def check_clock(private,now=None,*,block=False):
    t=get(private/'reservation.json')
    validate(t)
    require(t['epoch']==int((private/'epoch').read_text()),'reset epoch')
    require(t['boot']==current_boot(),'controller reboot')
    now=time.time() if now is None else now
    ticks=(uptime()-t['initial_ns'])/1e9
    seconds=now-t['epoch']
    require(0<=ticks and 0<=seconds and abs(ticks-seconds)<=5,'clock discontinuity')
    elapsed=max(ticks,seconds)
    require(elapsed<START_LIMIT,'start deadline')
    if block:require(elapsed+BLOCK_SECONDS<=START_LIMIT,'insufficient block allowance')
    require(0<=now-int((private/'latest').read_text())<2700,'publish before another start')
    require(not (private/'finished').exists(),'closed')
    return elapsed
def check_history(t,events,power,states):
    validate(t)
    def delta(s):
        dt=datetime.fromisoformat(s.replace('Z','+00:00'))
        require(dt.tzinfo is not None,'missing timezone')
        return dt.timestamp()-t['epoch']
    last=0
    for event in events:
        elapsed=delta(event['utc'])
        require(last<=elapsed<LIMIT,'invalid ledger time')
        if event['event']=='reserved':require(elapsed<START_LIMIT,'late start')
        last=elapsed
    require(len(power)==3 and {p['vm'] for p in power}==set(ROLES),'power scope')
    times=[delta(p['utc']) for p in power]
    require(last<=min(times) and max(times)<LIMIT,'shutdown deadline')
    require(max(times)<=delta(states['utc'])<LIMIT,'late instance view')
    require(all(p['state']==['PowerState/deallocated'] for p in power),'power result')
    require(all(states['states'][vm]==['PowerState/deallocated'] for vm in ROLES),'instance view')
    return Decimal(str(max(times)))*Decimal(t['rate'])/3600
