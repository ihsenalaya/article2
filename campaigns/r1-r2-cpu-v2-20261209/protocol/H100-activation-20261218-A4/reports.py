"""Independent, append-only report consumer. No Kubernetes writes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

def need(ok,why):
    if not ok:
        raise ValueError(why)

def strict(raw):
    def pairs(xs):
        need(len(dict(xs))==len(xs),"duplicate JSON field")
        return dict(xs)
    return json.loads(raw,object_pairs_hook=pairs)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def persist(path,raw):
    if path.exists():
        need(not path.is_symlink() and path.read_bytes()==raw,"conflicting replay")
        return
    with path.open("xb") as f:
        os.chmod(path,0o600)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd=os.open(str(path.parent),os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def validate(items,uid,leaf,epoch,binding,top):
    need(type(top) is int and top>0 and len(items)==top,"missing or extra report")
    previous=""
    for seq,item in enumerate(items,1):
        s=item["status"]
        need(type(s["evidenceSequence"]) is int and s["evidenceSequence"]==seq,"sequence gap or replay")
        need(s["podUID"]==uid and s["monitorEpoch"]==epoch and s["cgroupID"]==str(leaf) and
             s["trustBinding"]==binding and s["evidenceMode"]=="real","identity changed")
        need(s.get("previousEvidenceDigest","")==previous,"predecessor mismatch")
        need(not s.get("lossUnknown",False) and s.get("eventsDroppedSinceLastEvidence",0)==0,"loss or unknown counter")
        previous=s["signature"]["payloadDigest"]
        need(re.fullmatch("[0-9a-f]{64}",previous),"digest")
    return previous

def verify(exe,report,policy,certified_point,binding,*,historical_time=None):
    cmd=[str(exe),"-evidence-file",str(report),"-policy-file",str(policy),"-p256-public-hex",certified_point,
         "-trust-binding-sha256",binding,"-max-age","15s"]
    if historical_time is not None:
        cmd+=["-now-unix",str(int(historical_time))]
    p=subprocess.run(cmd,capture_output=True,timeout=5)
    result=strict(p.stdout)
    need(result.get("valid") is True and type(result["authorized_and_compliant"]) is bool,"invalid signature or evidence")
    return result

def capture(root,read,tip,*,uid,leaf,epoch,binding,exe,policy,point):
    """read(name) must return the exact bytes from the pinned guest spool.
    tip is a separate fresh API GET. Neither parameter is supplied by the Pod.
    A later tip extends the same local directory. Old signatures are not
    reevaluated as current permissions. Only the current tip can authorize.
    """
    need(re.fullmatch(r"[a-f0-9-]{36}",uid) and root.is_absolute(),"UID or path")
    folder=root/uid
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    need(folder.resolve()==folder and not folder.stat().st_mode&0o077,"unprotected destination")
    top=tip["status"]["evidenceSequence"]
    need(type(top) is int and 0<top<=100000,"tip")
    prior=[int(p.name.split(".")[0]) for p in folder.glob("*.published.json")]
    need(not prior or top>=max(prior),"tip rollback")
    persist(folder/(str(top)+".tip"),json.dumps(tip["status"],sort_keys=True,separators=(",",":")).encode())
    items=[]
    for n in range(1,top+1):
        prefix=f"{n:020d}"
        prepared=folder/(prefix+".prepared.json")
        published=folder/(prefix+".published.json")
        verdict=folder/(prefix+".verified")
        if not verdict.exists() or n==top:
            for path in (prepared,published):
                persist(path,read(uid+"/"+path.name))
        a,b=strict(prepared.read_bytes()),strict(published.read_bytes())
        need(a["status"]==b["status"] and a["spec"]==b["spec"],"changed publication")
        items.append(b)
        if verdict.exists():
            old=strict(verdict.read_bytes())
            need(old["raw"]==sha(published.read_bytes()) and old["valid"] is True,"changed archive")
        if n==top or not verdict.exists():
            v=verify(exe,published,policy,point,binding)
            if not verdict.exists():
                persist(verdict,json.dumps(dict(raw=sha(published.read_bytes()),received=int(time.time()),**v)).encode())
    digest=validate(items,uid,leaf,epoch,binding,top)
    need(items[-1]["status"]==tip["status"] and items[-1]["spec"]==tip["spec"],"API and ledger diverged")
    s=items[-1]["status"]
    return dict(count=top,digest=digest,valid=v["valid"],authorized_and_compliant=v["authorized_and_compliant"],
                uid=uid,leaf=leaf,epoch=epoch,binding_hash=binding,generation=s["policyGeneration"],
                decision_hash=s["decisionHash"],policy_hash=s["policyHash"],agent=s["agentIntegrity"]["imageDigest"])

def guest_reader(ssh):
    def read(name):
        need(re.fullmatch(r"[0-9a-f-]{36}/[0-9]{20}\.(prepared|published)\.json",name),"unsafe report path")
        return ssh("cat /var/lib/runtime-guard-agent/h100-reports/"+name)
    return read
