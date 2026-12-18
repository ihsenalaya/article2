"""Two-phase channel for a single open by a waiting device probe.
Never authorizes OCI, a model, CUDA or a key. The T verifier runs upstream.
"""
import os
import re
import hashlib
import json
import time
import ssl

def wire(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def validate(condition):
    if not condition:
        raise ValueError("device-only channel rejected")

def exchange(server,tls,peer,receive,run,session,observed,action,key,binding,deadline):
    validate(action in ("H0-device-positive","H0-device-negative"))
    validate(int(time.time())<deadline<=time.time()+15 and session)
    prior=None
    for stage in ("prepare","confirm"):
        server.settimeout(min(5,deadline-time.time()))
        tcp,_=server.accept()
        with tcp:
            tcp.settimeout(3)
            with tls.wrap_socket(tcp,server_side=True) as conn:
                validate(conn.version()=="TLSv1.3" and sha(conn.getpeercert(binary_form=True))==peer)
                q=receive(conn,time.monotonic()+3)
                if prior is None:
                    nonce=q["nonce"]
                    validate(re.fullmatch("[0-9a-f]{64}",nonce))
                validate(q==dict(stage=stage,session=session,observed=observed,nonce=nonce,previous=prior))
                now=int(time.time())
                validate(now<deadline-1)
                b=dict(request=q,action=action,binding=binding,issued=now,expires=deadline,
                       scope="device-only",may_launch_model=False,may_release_key=False)
                response=wire(dict(body=b,signature=key.sign(b"RuntimeGuard/H100/OCI/v1\0"+wire(b)).hex()))
                with (run/("transaction-"+stage)).open("xb") as file:
                    file.write(response)
                    file.flush()
                    os.fsync(file.fileno())
                prior=sha(response)
                conn.sendall(response+b"\n")
    return prior
