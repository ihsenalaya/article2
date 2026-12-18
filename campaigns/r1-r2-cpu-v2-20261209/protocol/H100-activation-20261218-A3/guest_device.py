#!/usr/bin/python3 -I
"""Guest bridge for a single authorized control, no CUDA call, no model."""
import os,json,sys,socket,time,hashlib,subprocess,struct,secrets,re
from pathlib import Path
sys.path.insert(0,"/opt/runtimeguard/h100")
import relay as r
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def command(*args):
    p=subprocess.run(args,timeout=8,stdout=subprocess.PIPE)
    if p.returncode and args[0].endswith("observe-assignment"):
        raise ValueError(json.loads(p.stdout)["error"])
    p.check_returncode()
    return p.stdout
def obs(p):
    tls="/var/lib/rancher/k3s/server/tls/"
    data=command(str(r.BASE/"observe-assignment"),"--phase","running","--pod",p["pod"],
                 "--uid",p["uid"],"--node",p["node"],"--namespace","rg-h0","--container","vllm",
                 "--ca",tls+"server-ca.crt","--client-cert",tls+"client-admin.crt","--client-key",tls+"client-admin.key")
    return json.loads(data)["observation"]

def hfn(data):
    v=14695981039346656037
    for b in data.encode():
        v=((v^b)*1099511628211)&((1<<64)-1)
    return v

def snapshot(p,leaf):
    def lookup(name,k):
        m=str(p["maps"][name])
        raw=command("bpftool","-j","map","lookup","id",m,"key","hex",*["%02x"%x for x in k])
        return json.loads(raw)
    c=lookup("cgroup_configs",struct.pack("<Q",leaf))
    # bpftool BTF output can differ. The authenticated plan is also read back by the agent.
    files=command("bpftool","-j","map","dump","id",str(p["maps"]["file_rules"])).decode()
    return dict(config=c,files=json.loads(files))

def connect(p,request):
    cfg=json.loads(r.guarded(r.BASE/"relay.json").read_bytes())
    tls=r.tls(r.guarded(r.BASE/"controller-ca.pem"),r.guarded(r.BASE/"relay.pem"),r.guarded(r.BASE/"relay.key",True))
    return r.forward(cfg,tls,request,time.monotonic()+7)

def proc(o):
    return dict(boot=o["Boot"],pid=o["PID"],leaf=int(o["Cgroup"]),container_id=o["ContainerID"],process_start_ticks=o["StartTicks"])

def start_channel(p,o,end):
    nonce=secrets.token_hex(32)
    previous=None
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(p["transport"]))
    for stage in ("prepare","confirm"):
        q=dict(stage=stage,nonce=nonce,session=p["session"],observed=proc(o),previous=previous)
        r.observe(q["observed"])
        with socket.socket(socket.AF_UNIX) as link:
            link.settimeout(min(4,r.remaining(end)))
            link.connect(str(r.SOCK))
            r.need(struct.unpack("3i",link.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0,"relay")
            link.sendall(r.wire(q)+b"\n")
            msg=r.frame(link,end)
        b=msg["body"]
        key.verify(bytes.fromhex(msg["signature"]),r.DOMAIN+r.wire(b))
        r.need(b["request"]==q and b["scope"]=="device-only" and b["action"]==p["action"] and
               b["issued"]<=time.time()<b["expires"]<=p["expiry"] and
               b["may_launch_model"] is False and b["may_release_key"] is False,"scope")
        previous=r.digest(r.wire(msg))
    return previous

def serve(folder):
    end=time.monotonic()+230
    sock=folder/"device.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.settimeout(180)
        server.bind(str(sock))
        sock.chmod(0o600)
        server.listen(1)
        s,_=server.accept()
        with s:
            pid,uid,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            s.settimeout(8)
            r.need(uid==0 and s.recv(64)==b"DEVICE_OPEN\n","device probe request")
            (folder/"pid").write_text(str(pid))
            while not (folder/"armed.json").exists():
                time.sleep(.045)
                r.remaining(end)
            p=json.loads(r.guarded(folder/"armed.json").read_bytes())
            o=obs(p)
            r.need(o==p["observation"] and pid==o["PID"] and o["ContainerDeviceObserved"],"observation mismatch")
            r.observe(proc(o))
            before=snapshot(p,int(o["Cgroup"]))
            (folder/"before.json").write_bytes(r.wire(before))
            linked=start_channel(p,o,end)
            req=dict(stage="device-open",previous=linked,challenge=secrets.token_hex(32),session=p["session"],
                     observed=proc(o),gpu=o["GPU"],uid=o["UID"],digest=r.digest(r.wire(before)))
            result=connect(p,req)
            b=result["body"]
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(p["release"])).verify(
                bytes.fromhex(result["signature"]),b"RuntimeGuard/H0/device/v1\0"+r.wire(b))
            r.need(b["request"]==req and b["path"]=="/dev/nvidia0" and b["operation"]=="O_RDONLY"
                   and b["issued"]<=time.time()<b["expires"]<=min(p["expiry"],b["issued"]+4),"stale response")
            r.observe(proc(o))
            s.sendall(b"G")
            result=json.loads(s.makefile("rb").readline(4096))
            (folder/"result.json").write_bytes(r.wire(result))
            r.observe(proc(o))
            after=snapshot(p,int(o["Cgroup"]))
            (folder/"after.json").write_bytes(r.wire(after))
            last=obs(p)
            (folder/"last.json").write_bytes(r.wire(last))
            r.need(o==last and before==after,"device control changed")
            (folder/"complete").touch()
            while not (folder/"finish").exists():
                r.remaining(end)
                time.sleep(.15)
            s.sendall(b"X")
if __name__=="__main__":
    if sys.argv[1]=="observe":
        print(json.dumps(obs(json.load(sys.stdin))))
    else:
        serve(Path(sys.argv[1]))
