#!/usr/bin/python3 -I
"""Host createRuntime hook. No default authorization or Pod-controlled trust pin."""
import hashlib,json,os,re,secrets,socket,struct,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from runtime import BASE,parse,require,trusted_file

DOMAIN=b"RuntimeGuard/H100/OCI/v1\0"
def wire(x):
    return json.dumps(x,separators=(",",":"),sort_keys=True,allow_nan=False).encode()
def observe(state):
    pid=state["pid"]
    require(type(pid) is int and pid>0 and state["status"] in ("creating","created"),"late hook")
    cid=state["id"]
    require(re.fullmatch("[0-9a-f]{64}",cid),"container ID")
    p=Path("/proc")/str(pid)
    def start():
        return int((p/"stat").read_text().rsplit(")",1)[1].split()[19])
    before=start()
    row=(p/"cgroup").read_text().strip()
    require(row.startswith("0::/") and "\n" not in row,"unrecognized cgroup")
    leaf=Path("/sys/fs/cgroup")/row[4:]
    require(leaf.resolve()==leaf and leaf.name in (cid,"cri-containerd-"+cid+".scope"),"wrong runtime cgroup")
    require(str(pid) in (leaf/"cgroup.procs").read_text().split() and before==start(),"PID changed")
    return dict(boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),pid=pid,
                process_start_ticks=before,container_id=cid,leaf=leaf.stat().st_ino)

def exchange(request,timeout):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect("/run/runtimeguard/h100-verifier.sock")
        require(struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0,"untrusted peer")
        s.sendall(wire(request)+b"\n")
        data=s.makefile("rb").readline(65537)
        require(0<len(data)<=65536 and data.endswith(b"\n"),"incomplete answer")
        return parse(data)

def wait_for_release(pin,read,ask,clock=time.time,mono=time.monotonic):
    public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin["release_key"]))
    require(pin["session"] and pin["release_key"]!=pin["decision_key"] and
            pin["release_key"]!=pin["assignment_key"] and pin["assignment_key"]!=pin["decision_key"],
            "key separation")
    end=mono()+40
    original=read()
    request=dict(session=pin["session"],observed=original,nonce=secrets.token_hex(32))
    prior=None
    for stage in ("prepare","confirm"):
        require(mono()<end and clock()<pin["deadline"] and read()==original,"closed or changed")
        req=dict(request,stage=stage,previous=prior)
        reply=ask(req,max(0.001,min(end-mono(),pin["deadline"]-clock())))
        b=reply["body"]
        public.verify(bytes.fromhex(reply["signature"]),DOMAIN+wire(b))
        now=clock()
        require(wire(b["request"])==wire(req) and type(b["issued"]) is int and type(b["expires"]) is int
                and 0<=now-b["issued"]<=15 and now<b["expires"]<=min(pin["deadline"],b["issued"]+15),
                "expired or mismatched release")
        require(all(b[k] is True for k in ("provisional_deny","signed_d","verified_p","effective_enforce",
            "map_readback","agent_live","tpm_certified","assignment_verified","protected_shutdown",
            "immutable_model","cc_on","attestation_fresh","no_loss","native_hooks")),"missing gate evidence")
        require(b["action"]==pin["action"] and b["decision_key"]==pin["decision_key"] and
                b["assignment_key"]==pin["assignment_key"] and
                b["action"] in ("H0-transformers","H0-vllm","H0-device-positive","H0-device-negative","E10"),
                "unapproved release")
        identity=b["binding"]
        require(all(re.fullmatch("[0-9a-f]{64}",identity[k]) for k in (
            "decision","policy","assignment","evidence","model","tpm_binding","image","maps")) and
            identity["image"]==pin["image"] and identity["model"]==pin["model"] and
            identity["uid"]==pin["uid"] and identity["uid"] and
            type(identity["generation"]) is int and identity["generation"]>0,"binding missing")
        if stage=="prepare":
            before=wire(identity)
            prior=hashlib.sha256(wire(reply)).hexdigest()
        else:
            require(before==wire(identity) and b["nonce_consumed"] is True,"release drift or replay")
    require(read()==original and mono()<end and clock()<b["expires"],"lost continuity")
    return original

if __name__=="__main__":
    state=parse(sys.stdin.buffer.read(65537))
    pin=parse(trusted_file(BASE/"host.json"))
    wait_for_release(pin,lambda:observe(state),exchange)
