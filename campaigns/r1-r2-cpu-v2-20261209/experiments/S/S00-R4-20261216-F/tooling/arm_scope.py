"""Private ARM transport. Run from the existing lab directory. No start at import."""
import hashlib
import sys,json,time,subprocess,os,datetime
from pathlib import Path
from reservation import current_boot,ROLES,ID,check_clock
from policy_s import require,get
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def commit(p,v):
    tmp=p.with_name('.'+p.name+'.'+str(time.time_ns()))
    with tmp.open('x') as out:
        json.dump(v,out,sort_keys=True,indent=2);out.write('\n');out.flush();os.fsync(out.fileno())
    try:os.link(tmp,p)
    finally:tmp.unlink()
    fd=os.open(p.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def opaque(identity):return hashlib.sha256(identity.encode()).hexdigest()
def identities(path):
    return {r:opaque(get(path/(r+'.new.json'))['properties']['vmId']) for r in ROLES}
def route(role,verb,private=None):
    import recreate as arm
    allowed=role in ROLES
    require(allowed or (role==arm.wb and verb=='view'),'out of scope')
    def live():
        x=arm.get(arm.vm(role));arm.fresh(role,x)
        require(x['location']=='eastus2' and x['tags']['role']==role[13:] and
            x['properties']['hardwareProfile']['vmSize']==ROLES.get(role,'Standard_D8s_v7'),'resource drift')
        ident=x['properties']['vmId']
        require(ident==arm.read(role+'.new.json')['properties']['vmId'],'replaced resource')
        return opaque(ident)
    ident=live()
    if verb=='id':return ident
    from views import state
    status=state(arm.status(role))
    if verb=='view':return status
    if status is None:
        for i in range(12):
            time.sleep(2)
            status=state(arm.status(role))
            if status is not None:break
        else:raise TimeoutError('power state still absent')
    require(private==Path.cwd()/ID and verb in ('start','release') and allowed,'invalid action')
    p=Provider(private)
    token=p.owner()
    require(token and p.reserved(token)[role]==ident and live()==ident,'owner')
    marker=private/(role+'.starting')
    if verb=='start':
        require(status=='PowerState/deallocated' and (private/'watchdog-lease').read_text().strip()==token,'start guard')
        require(check_clock(private)<3300 and not (private/'releasing').exists(),'closed')
        commit(marker,dict(utc=utc(),reservation_id=token,vm=role,identity=ident))
        require(not (private/'releasing').exists() and p.owner()==token,'release started')
        from bridge import claim
        claim(role,token,ident)
        try:arm.request(arm.vm(role)+'/start','POST')
        except Exception as e:
            commit(private/(role+'.response-error'),dict(utc=utc(),error=type(e).__name__))
        # Request logged before POST. Only independent instance views may advance the controller.
        return 'dispatch-recorded-await-view'
    else:
        require((private/'releasing').exists(),'release not initiated')
        if not marker.exists():return status
        m=get(marker)
        require((m['vm'],m['identity'],m['reservation_id'])==(role,ident,token),'foreign start')
        if status!='PowerState/deallocated':
            if status!='PowerState/deallocating':arm.request(arm.vm(role)+'/deallocate','POST')
            for _ in range(25):
                time.sleep(2)
                if arm.status(role)==['PowerState/deallocated']:break
    return state(arm.status(role))
class Provider:
    def __init__(self,private):
        self.p=private.resolve()
        self.lab=self.p.parent
        require(self.p.name==ID,'private path')
    def boot(self):return current_boot()
    def owner(self):
        if (self.p/'finished').exists() or not (self.p/'owner.json').exists():return None
        record=get(self.p/'owner.json')
        require(record['id']==ID and record['reservation_id']==get(self.p/'reservation.json')['reservation_id'],'invalid owner')
        return record['reservation_id']
    def reserved(self,token):
        require(token and token==self.owner(),'foreign owner')
        record=get(self.p/'owner.json')
        ids=identities(self.lab)
        require(record['identities']==ids==get(self.p/'reservation.json')['identities'],'foreign machine')
        return ids
    def acquisition_sequence(self):
        return len(list((self.p/'steps').glob('*.done')))
    def arm(self,role,action,timeout=60):
        # Only read operations may be retried here. A start is never reissued.
        for i in range(3 if action in ('id','view') else 1):
            try:return self.once(role,action,timeout)
            except (ValueError,subprocess.TimeoutExpired):
                if action not in ('id','view') or i==2:raise
                time.sleep(2)
    def once(self,role,action,timeout):
        proc=subprocess.run([sys.executable,'-B',__file__,role,action,str(self.p)],cwd=self.lab,timeout=timeout,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if proc.returncode:
            with (self.p/(role+'.'+action+'.stderr')).open('ab') as out:out.write(proc.stderr)
        require(proc.returncode==0,'ARM '+role+' '+action+' failed')
        return json.loads(proc.stdout.splitlines()[-1])
    def identity(self,role):return self.arm(role,'id')
    def instance_view(self,role):return self.arm(role,'view')
    def staged(self,token):
        self.reserved(token)
        return any((self.p/n).exists() for n in ('staging','audit-staging','host-owned','rc-owned'))
    def release_gate(self,token):
        self.reserved(token)
        m=self.p/'releasing'
        if not m.exists():commit(m,dict(reservation_id=token,utc=utc()))
        require(get(m)['reservation_id']==token,'release token')
    def deallocate(self,token,role,identity,timeout=75):
        require(self.reserved(token).get(role)==identity and role in ROLES,'unowned resource')
        self.release_gate(token)
        return self.arm(role,'release',timeout)
    def save_views(self,token,views):
        self.reserved(token)
        require(set(views)==set(ROLES),'view coverage')
        commit(self.p/('views-'+str(time.time_ns())+'.json'),dict(utc=utc(),reservation_id=token,views=views))
    def restore(self,token,timeout):
        self.release_gate(token)
        cmd=Path(__file__).with_name('restore_scope.py')
        require(cmd.is_file(),'missing restoration transport')
        result=subprocess.run([sys.executable,'-B',str(cmd)],cwd=os.environ['X'],timeout=timeout)
        require(result.returncode==0,'restore failed')
        return get(self.p/'restoration.json')
if __name__=='__main__':
    require(__debug__ and len(sys.argv)==4,'command')
    print(json.dumps(route(sys.argv[1],sys.argv[2],Path(sys.argv[3]))))
