#!/usr/bin/python3 -I
"""Guest side of the three post-OCI queries. No local approval or signer."""
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import sys
import time

sys.path.insert(0,"/opt/runtimeguard/h100")
import relay as r


def load(path):
    return json.loads(r.guarded(path).read_bytes(), object_pairs_hook=r.unique)


def main():
    root=Path("/run/rg-h0/launch")
    r.guarded(root)
    private=load(r.BASE/"launch-private.json")
    ob=private["observed"]
    cfg=load(r.BASE/"relay.json")
    host=load(r.BASE/"host.json")
    context=r.guarded(root/"context.json").read_bytes()
    client=json.loads(context,object_pairs_hook=r.unique)
    c=client["context"]
    action=client["action"]
    r.need(action==host["action"] and action in ("H0-transformers","H0-vllm")
           and c["session"]==host["session"] and c["uid"]==host["uid"]
           and (c["pid"],c["container_id"],c["leaf"],c["boot"])==
               (ob["pid"],ob["container_id"],ob["leaf"],ob["boot"])
           and c["deadline"]<=host["deadline"],"session mismatch")
    tls=r.tls(r.guarded(r.BASE/"controller-ca.pem"),r.guarded(r.BASE/"relay.pem"),
              r.guarded(r.BASE/"relay.key",private=True))
    end=time.monotonic()+min(30,c["deadline"]-time.time())
    digest=hashlib.sha256(context).hexdigest()
    path=root/"control.sock"
    seen=set()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            path.chmod(0o600)
            listener.listen(1)
            for stage in ("acquire","before-consumption","after-consumption"):
                listener.settimeout(r.remaining(end))
                s,_=listener.accept()
                with s:
                    pid,_,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    r.need(pid==ob["pid"],"wrong workload peer")
                    r.observe(ob)
                    q=r.frame(s,end)
                    r.need(set(q)=={"stage","action","challenge","context_sha256","session"}
                           and q["stage"]==stage and q["action"]==action and q["session"]==c["session"]
                           and q["context_sha256"]==digest and re.fullmatch("[a-f0-9]{64}",q["challenge"])
                           and q["challenge"] not in seen,"unexpected live request")
                    seen.add(q["challenge"])
                    upstream=dict(request=q,observed=ob)
                    result=r.forward(cfg,tls,upstream,end)
                    r.observe(ob)
                    r.need(r.guarded(root/"context.json").read_bytes()==context
                           and time.time()<c["deadline"] and result["body"]["request"]==q,"late or unrelated reply")
                    s.settimeout(r.remaining(end))
                    s.sendall(r.wire(result)+b"\n")
        finally:
            path.unlink()


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("H0 socket closed",type(exc).__name__,file=sys.stderr)
        sys.exit(75)
