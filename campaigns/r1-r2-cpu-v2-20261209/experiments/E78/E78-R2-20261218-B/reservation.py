"""S-R4 lease admission. No implicit funding, time extension or clock failover."""
import secrets,time
from decimal import Decimal
from datetime import datetime
from policy_s import ID,require,get,Path
import clock_source as clocks

LIMIT=36000
START_LIMIT=34200
RELEASE_RESERVE=1800
BLOCK_SECONDS=300
MAX_USD=Decimal("11.00")
ROLES={'runtimeguard-pilot':'Standard_D4s_v7','runtimeguard-control-plane':'Standard_D4s_v7','runtimeguard-worker-a':'Standard_D8s_v7'}
def current_boot():return clocks.kernel_boot()
def uptime():return clocks.stamp()[0]
def checked_rate(rates):
    require(set(rates)==set(ROLES.values()),'wrong price scope')
    total=Decimal()
    for sku in ROLES.values():
        p=rates[sku]['price']
        require(p['currencyCode']=='USD' and p['armRegionName']=='eastus2' and p['armSkuName']==sku,'wrong price scope')
        require(p['unitOfMeasure']=='1 Hour' and p['type']=='Consumption','hourly consumption only')
        amount=Decimal(str(p['unitPrice']))
        require(amount.is_finite() and amount>0,'unpriced')
        total+=amount
    return total

def ticket(rates,identities,*,approved_seconds,compute_cap_usd,absolute_deadline_ns):
    rate=checked_rate(rates)
    first=clocks.origin(approved_seconds)
    boot,mono=clocks.stamp()
    t=dict(id=ID,reservation_id=secrets.token_hex(16),identities=identities,
           epoch=first['utc_ns']//clocks.NS,boot=current_boot(),initial_ns=boot,initial_mono_ns=mono,
           clock_origin=first,approved_seconds=approved_seconds,compute_cap_usd=str(compute_cap_usd),
           roles=ROLES,rate=str(rate),absolute_deadline_ns=absolute_deadline_ns)
    validate(t)
    return t

def validate(t):
    first=clocks.validate_sample(t['clock_origin'])
    seconds=t['approved_seconds']
    cap=Decimal(str(t['compute_cap_usd']))
    require(t['id']==ID and type(seconds) is int and RELEASE_RESERVE<seconds<=LIMIT,'reservation')
    require(cap.is_finite() and 0<cap<=MAX_USD and t['roles']==ROLES,'reservation scope')
    require(t['epoch']==first['utc_ns']//clocks.NS and type(t['epoch']) is int and t['epoch']>0,'reset epoch')
    require(type(t['absolute_deadline_ns']) is int and t['absolute_deadline_ns']>first['utc_ns'],'absolute deadline')
    require(set(t['identities'])==set(ROLES) and len(set(t['identities'].values()))==len(ROLES),'machine identity')
    rate=Decimal(t['rate'])
    require(rate.is_finite() and 0<rate*seconds<=cap*3600,'price ceiling')

def duration_s(t):
    return min(t['approved_seconds'],(t['absolute_deadline_ns']-t['clock_origin']['utc_ns'])/clocks.NS)

def start_limit_s(t):return duration_s(t)-RELEASE_RESERVE

def elapsed_s(t):
    validate(t)
    wall,ticks=clocks.LeaseClock(t).elapsed()
    # Do not let the sampling period relax the wall deadline, even by a fraction of a second.
    return max(wall,ticks,(time.time_ns()-t['clock_origin']['utc_ns'])/clocks.NS)

def check_clock(private,*,unit_seconds=0):
    t=get(private/'reservation.json')
    validate(t)
    require(t['epoch']==int((private/'epoch').read_text()),'reset epoch')
    now=time.time_ns()
    clock=clocks.LeaseClock(t)
    wall,ticks=clock.elapsed()
    measured=clock.last[0]
    elapsed=max(wall,ticks,(max(now,time.time_ns())-t['clock_origin']['utc_ns'])/clocks.NS)
    require(elapsed<start_limit_s(t),'start deadline')
    require(not (private/'finished').exists() and not (private/'releasing').exists(),'closed')
    age=time.time()-int((private/'latest').read_text())
    require(0<=age<2700,'publish before another start')
    if unit_seconds:
        # S8 starts a whole unit (three sequential starts or one series of Pods) only if its measured duration fits.
        require(type(unit_seconds) is int and 0<unit_seconds<=3600,'unit scope')
        allowance=unit_seconds
        required=clocks.drift_bound(measured)
        used=abs((measured['utc_ns']-t['clock_origin']['utc_ns'])-(measured['tick_ns']-t['clock_origin']['tick_ns']))
        require(used+required<clocks.TOLERANCE_NS,'insufficient block clock headroom')
        require(elapsed_s(t)+allowance<=start_limit_s(t),'insufficient block allowance')
        require(age+unit_seconds<3000,'insufficient publication headroom')
    return elapsed

def check_history(t,events,power,states):
    validate(t)
    def delta(s):
        dt=datetime.fromisoformat(s.replace('Z','+00:00'))
        require(dt.tzinfo is not None,'missing timezone')
        return (round(dt.timestamp()*1e6)*1000-t['clock_origin']['utc_ns'])/clocks.NS
    last=0
    for event in events:
        elapsed=delta(event['utc'])
        require(last<=elapsed<duration_s(t),'invalid ledger time')
        if event['event']=='reserved':require(elapsed<start_limit_s(t),'late start')
        last=elapsed
    require(len(power)==3 and {p['vm'] for p in power}==set(ROLES),'power scope')
    times=[delta(p['utc']) for p in power]
    require(last<=min(times) and max(times)<duration_s(t),'shutdown deadline')
    require(max(times)<=delta(states['utc'])<duration_s(t),'late instance view')
    require(all(p['state']==['PowerState/deallocated'] for p in power),'power result')
    require(all(states['states'][vm]==['PowerState/deallocated'] for vm in ROLES),'instance view')
    return Decimal(str(max(times)))*Decimal(t['rate'])/3600
