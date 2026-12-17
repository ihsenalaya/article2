"""Independent Linux process exercise. Only the guardian's disposable child is controllable.
The provider and its instance view are simulated. No cloud client is loaded.
"""
import json,os,signal,socket,subprocess,sys,time
from pathlib import Path
from lab_bao import HERE,check,environment
sys.path.insert(0,str(HERE.parent/"H100-R5-20261217"))
from shutdown import Reservation,guard

FAKE="/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/fictional/providers/Microsoft.Compute/virtualMachines/lab"
ME=str(Path(__file__).resolve())

class ProcessAdapter:
    def __init__(self,lease,temporary_failure):
        self.lease=lease
        self.fail=temporary_failure
        self.calls=0
        self.vm=subprocess.Popen([sys.executable,"-I","-B","-c","import time;time.sleep(20)"],
                                 env=environment(Path.cwd()),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
    def view(self,identity):
        check(identity==FAKE,"foreign target")
        return {"id":FAKE,"lease":self.lease,"size":"Standard_NCC40ads_H100_v5",
                "power":"PowerState/running" if self.vm.poll() is None else "PowerState/deallocated"}
    def deallocate_if_owner(self,identity,lease):
        check((identity,lease)==(FAKE,self.lease),"wrong lease")
        self.calls+=1
        if self.fail:
            self.fail=False
            raise TimeoutError("synthetic transport outage")
        self.vm.terminate()
        self.vm.wait(timeout=2)

def watcher(fd,scenario):
    channel=socket.socket(fileno=fd)
    channel.settimeout(1.0)
    line=channel.recv(2048)
    msg=json.loads(line)
    lease=msg["lease"]
    plan=Reservation(FAKE,lease,msg["start"],msg["start"]+10,6,"0.01","0.01")
    start=time.monotonic()
    adapter=ProcessAdapter(lease,scenario=="provider_retry")
    alarms=[]
    try:
        channel.send(b"armed")
        def heartbeat():
            record=json.loads(channel.recv(2048))
            return record
        answer=guard(plan,FAKE,adapter,heartbeat,lambda _:None,alarms.append)
        check(adapter.vm.returncode==-signal.SIGTERM,"simulated VM was not stopped by guardian")
        check(answer==dict(confirmed=True,in_time=True),"unconfirmed")
        print(json.dumps(dict(scenario=scenario,elapsed_s=round(time.monotonic()-start,3),
            attempts=adapter.calls,alerts=len(alarms),child_stopped=True,provider="local_process_only")))
    finally:
        if adapter.vm.poll() is None:
            adapter.vm.terminate()
            adapter.vm.wait(timeout=1)
        channel.close()

def owner(fd,scenario):
    channel=socket.socket(fileno=fd)
    channel.settimeout(4)
    lease=os.urandom(16).hex()
    channel.send(json.dumps(dict(start=int(time.time()),lease=lease)).encode())
    check(channel.recv(24)==b"armed","no guardian")
    if scenario=="killed":
        os.kill(os.getpid(),signal.SIGKILL)
    if scenario=="exit75":return 75
    if scenario=="hang":
        time.sleep(7)
        return 0
    while True:
        try:
            channel.send(json.dumps(dict(lease=lease,utc=time.time(),progress=scenario!="stalled",
                                         abort=scenario in ("provider_retry","normal"))).encode())
            if scenario!="deadline":break
            time.sleep(.5)
        except (BrokenPipeError,ConnectionResetError):
            break
    return 0

def exercise(work):
    rows=[]
    for case in ("normal","exit75","killed","hang","stalled","provider_retry","deadline"):
        left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        children=[]
        def start(role,s):
            p=subprocess.Popen([sys.executable,"-B",ME,role,str(s.fileno()),case],cwd=work,env=environment(work),
                start_new_session=True,pass_fds=(s.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE)
            children.append(p)
            s.close()
            return p
        try:
            g=start("guard",left)
            c=start("owner",right)
            data,_=g.communicate(timeout=14)
            check(g.returncode==0,"guardian failed")
            row=json.loads(data)
            if case=="hang":
                check(c.poll() is None,"hung controller had already exited")
                c.terminate()
            rc=c.wait(timeout=5)
            check(rc==dict(killed=-signal.SIGKILL,exit75=75,hang=-signal.SIGTERM).get(case,0),"owner outcome")
            check(row["child_stopped"] and row["attempts"]==(2 if case=="provider_retry" else 1),"stop mismatch")
            if case=="provider_retry":check(row["alerts"]==1,"provider failure missed")
            if case=="deadline":check(3<=row["elapsed_s"]<=8,"exit margin missed")
            row["owner_exit"]=rc
            rows.append(row)
        finally:
            left.close()
            right.close()
            for p in children:
                if p.poll() is None:p.terminate();p.wait(timeout=3)
    return rows

if __name__=="__main__":
    role,fd,scenario=sys.argv[1:]
    if role=="guard":watcher(int(fd),scenario)
    elif role=="owner":raise SystemExit(owner(int(fd),scenario))
    else:raise SystemExit(2)
