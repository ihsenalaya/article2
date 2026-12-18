#!/usr/bin/env python3
"""H0-only launch client for the protected container, after the mandatory OCI release."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT=Path("/opt/rg-verified")
LIVE=Path("/run/rg-session")
MODEL=Path("/models/Qwen2.5-7B-Instruct")
DOMAIN=b"RuntimeGuard/H0/live/v1\0"

def need(ok):
    if not ok:
        raise ValueError("unapproved live H0 dispatch")

def protected(path):
    st=path.stat()
    need(path.resolve()==path and path.is_file() and st.st_uid==0
         and not st.st_mode & 0o022 and os.statvfs(path).f_flag & os.ST_RDONLY)
    return path.read_bytes()

def dispatch(action):
    need(sys.flags.isolated and action in ("H0-transformers","H0-vllm")
         and os.environ.get("RG_AUTHORIZED_PHASE")=="H0")
    src=ROOT/"H100-R5-20261217"
    protected(src/"preflight.py")
    need(MODEL.is_dir() and MODEL.resolve()==MODEL and os.statvfs(MODEL).f_flag & os.ST_RDONLY)
    sys.path.insert(0,str(src))
    import preflight as gate
    need(Path(gate.__file__).resolve()==src/"preflight.py")
    raw=protected(LIVE/"context.json")
    ctx=gate.strict_load(raw)
    expected=ctx["context"]
    public=ctx["verifier_key"]
    need(public not in (expected["decision_key"],ctx["assignment_key"]) and ctx["action"]==action)
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    sequence=["acquire","before-consumption","after-consumption"]
    end=time.monotonic()+12
    def ask():
        remaining=end-time.monotonic()
        need(remaining>0 and time.time()<expected["deadline"] and protected(LIVE/"context.json")==raw)
        req=dict(action=action,stage=sequence.pop(0),challenge=secrets.token_hex(32),
                 context_sha256=hashlib.sha256(raw).hexdigest(),session=expected["session"])
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(min(remaining,4))
            conn.connect(str(LIVE/"control.sock"))
            need(struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0)
            conn.sendall(gate.canonical(req)+b"\n")
            frame=conn.makefile("rb").readline(1048577)
            need(0<len(frame)<=1048576 and frame.endswith(b"\n"))
        outer=gate.strict_load(frame)
        body=outer["body"]
        key.verify(bytes.fromhex(outer["signature"]),DOMAIN+gate.canonical(body))
        now=time.time()
        need(gate.canonical(body["request"])==gate.canonical(req) and type(body["issued"]) is int
             and type(body["expires"]) is int and 0<=now-body["issued"]<=5
             and now<body["expires"]<=min(body["issued"]+5,expected["deadline"])
             and time.monotonic()<end)
        return body
    grant=ask()
    need(grant["reserved_by_external_ledger"] is True)
    receipt=grant["receipt"]
    receipt_sha=hashlib.sha256(gate.canonical(receipt)).hexdigest()
    def inspect():
        response=ask()
        need(response["receipt_sha256"]==receipt_sha and response["observed_oci_peer"] is True)
        if not sequence:
            need(response["external_nonce_consumed"] is True)
        return response["facts"]
    # A second local ledger enforces one use within this Pod. The independent durable
    # authority must consume the same nonce before the final live reply.
    db=Path("/tmp/rg-h0-consumed.sqlite")
    fd=os.open(db,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    os.close(fd)
    return gate.dispatch(action,MODEL,receipt,public,expected,db,inspect)

if __name__=="__main__":
    try:
        need(len(sys.argv)==3 and sys.argv[2]==str(MODEL))
        result=dispatch(sys.argv[1])
        print(json.dumps(result,allow_nan=False))
    except Exception as exc:
        print("H0 held",type(exc).__name__,file=sys.stderr)
        sys.exit(75)
