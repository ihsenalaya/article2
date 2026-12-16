from recreate import *
base=Path('S00-R2-20261216')
def validate(n):
 x=get(vm(n));fresh(n,x)
 assert x['properties']['vmId']==read(n+'.new.json')['properties']['vmId']
 assert x['location']=='eastus2' and x['tags']['role']==n[13:]
 return status(n)
def before(n):
 assert validate(n)==['PowerState/deallocated']
def start(n):
 before(n)
 (base/(n+'.reserved')).touch(exist_ok=False)
 log('starting',n)
 request(vm(n)+'/start','POST')
 for _ in range(60):
  time.sleep(4)
  if status(n)==['PowerState/running']:log(n,'running');return
 raise TimeoutError(n)
def finish(n):
 if not (base/(n+'.reserved')).exists():return
 validate(n);stop(n);state=validate(n);assert state==['PowerState/deallocated']
 return dict(vm=n,state=state,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
if sys.argv[1]=='start':
 assert get(rule)['properties']['sourceAddressPrefix']==client+'/32'
 together(before,[pilot,cp,wa,wb])
 assert not (base/'finished').exists()
 together(start,[pilot,cp,wa])
elif sys.argv[1]=='stop':
 save('S00-R2-20261216/power.json',together(finish,[pilot,cp,wa]));(base/'finished').touch()
