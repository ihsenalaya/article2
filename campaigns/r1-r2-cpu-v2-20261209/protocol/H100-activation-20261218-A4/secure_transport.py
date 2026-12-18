#!/usr/bin/env python3
"""One-shot mTLS front end for the external H0 verifier. Never signs a permit."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

OCI=b"RuntimeGuard/H100/OCI/v1\0"
LIVE=b"RuntimeGuard/H0/live/v1\0"
STAGES=("prepare","confirm","acquire","before-consumption","after-consumption")


def need(ok):
    if not ok:
        raise ValueError("unapproved request")


def wire(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def left(end):
    t=end-time.monotonic()
    need(t>0)
    return t


def receive(conn,end):
    frame=bytearray()
    while len(frame)<65536:
        conn.settimeout(left(end))
        chunk=conn.recv(min(4096,65536-len(frame)))
        need(chunk)
        frame.extend(chunk)
        if b"\n" in chunk:
            x=json.loads(frame)
            need(isinstance(x,dict) and wire(x)+b"\n"==frame)
            return x
    raise ValueError("oversized message")


def forward(path,raw,end):
    st=path.lstat()
    need(stat.S_ISSOCK(st.st_mode) and not st.st_mode & 0o077 and st.st_uid==os.getuid())
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as local:
        local.settimeout(left(end))
        local.connect(str(path))
        _,uid,_=struct.unpack("3i",local.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        need(uid==os.getuid())
        local.sendall(wire(raw)+b"\n")
        return receive(local,end)


def serve(cred,run, *, port=19443, on_listen=None):
    for folder in (cred,run):
        st=folder.stat()
        need(folder.is_absolute() and folder.resolve()==folder and folder.is_dir()
             and not st.st_mode&0o077 and st.st_uid==os.getuid())
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(cred/"controller-ca.pem"))
    ctx.load_cert_chain(str(cred/"controller.pem"),str(cred/"controller.key"))
    peer=(cred/"client.sha256").read_text().strip()
    raw=(run/"admission.json").read_bytes()
    pin=json.loads(raw)
    need(wire(pin)==raw and pin["session"] and pin["action"] in ("H0-transformers","H0-vllm")
         and pin["deadline"]>time.time())
    end=time.monotonic()+min(80,pin["deadline"]-time.time())
    need(len({pin[name] for name in ("release_key","assignment_key","decision_key","verifier_key")})==4)
    seen=set()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        # A previous single-use session may still have sockets in TIME_WAIT.
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(("127.0.0.1",port))
        s.listen(1)
        if on_listen is not None:
            on_listen(s.getsockname()[1])
        for i,stage in enumerate(STAGES):
            s.settimeout(left(end))
            tcp,_=s.accept()
            with tcp:
                tcp.settimeout(min(5,left(end)))
                with ctx.wrap_socket(tcp,server_side=True) as conn:
                    need(sha(conn.getpeercert(binary_form=True))==peer)
                    incoming=receive(conn,end)
                    q=incoming if i<2 else incoming["request"]
                    need(q["stage"]==stage and q["session"]==pin["session"])
                    observed=wire(incoming["observed"])
                    if i==0:
                        first=observed
                        nonce=q["nonce"]
                        need(q["previous"] is None and re.fullmatch("[a-f0-9]{64}",nonce))
                    elif i==1:
                        need(q["nonce"]==nonce and q["previous"]==prior)
                    else:
                        need(q["action"]==pin["action"] and q["challenge"] not in seen
                             and re.fullmatch("[a-f0-9]{64}",q["challenge"]))
                        seen.add(q["challenge"])
                        if i==2:
                            context=q["context_sha256"]
                        need(q["context_sha256"]==context)
                    need(first==observed and time.time()<pin["deadline"])
                    reply=forward(run/"authority.sock",incoming,end)
                    body=reply["body"]
                    key=pin["release_key" if i<2 else "verifier_key"]
                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                        bytes.fromhex(reply["signature"]),(OCI if i<2 else LIVE)+wire(body))
                    now=time.time()
                    age=15 if i<2 else 5
                    need(wire(body["request"])==wire(q) and 0<=now-body["issued"]<=age
                         and now<body["expires"]<=min(body["issued"]+age,pin["deadline"])
                         and (run/"admission.json").read_bytes()==raw)
                    if i==0:
                        prior=sha(wire(reply))
                        binding=wire(body["binding"])
                    if i==1:
                        need(body["nonce_consumed"] is True and wire(body["binding"])==binding)
                    if i==2:
                        need(body["reserved_by_external_ledger"] is True)
                    if i==4:
                        need(body["external_nonce_consumed"] is True)
                    conn.settimeout(left(end))
                    conn.sendall(wire(reply)+b"\n")


if __name__=="__main__":
    try:
        serve(Path(sys.argv[1]),Path(sys.argv[2]))
    except Exception as exc:
        print("H0 channel stopped",type(exc).__name__,file=sys.stderr)
        sys.exit(75)
