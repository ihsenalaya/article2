"""Freeze a one-use nonce set, then replay native P-256 receipts offline."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import statistics
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

DOMAIN="RuntimeGuard/E10/vTPM-cost/v1"
N=1000
ORDER=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
def require(cond,why):
    if not cond: raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def pairs(values):
    require(len(dict(values))==len(values),"duplicate JSON field")
    return dict(values)
def parse(data):return json.loads(data,object_pairs_hook=pairs)
def canonical(p):return json.dumps(p,separators=(",",":"),allow_nan=False).encode()+b"\n"
def key(point):
    require(re.fullmatch("04[0-9a-f]{128}",point),"uncompressed P-256 point required")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(point))
def freeze(reservation,point,path):
    key(point)
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}",reservation),"reservation")
    nonces=[secrets.token_hex(32) for i in range(N)]
    require(len(set(nonces))==N,"nonce collision")
    data=canonical(dict(Domain=DOMAIN,Reservation=reservation,Point=point,Nonces=nonces))
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return digest(data)
def challenge(pin,name,binding,nonce,i):
    data=DOMAIN.encode()+b"\x00"+bytes.fromhex(pin+name+binding+nonce)+i.to_bytes(4,"big")
    return digest(data)
def verify(point,plan,sha256,records,*,binding=None,key_name=None):
    k=key(point)
    data=Path(plan).read_bytes()
    require(digest(data)==sha256,"untrusted plan")
    p=parse(data)
    require(list(p)==["Domain","Reservation","Point","Nonces"] and canonical(p)==data and
            p["Domain"]==DOMAIN and p["Point"]==point and re.fullmatch(r"[a-zA-Z0-9._-]{1,128}",p["Reservation"]),"scope")
    nonces=p["Nonces"]
    require(len(nonces)==len(set(nonces))==N and all(re.fullmatch("[0-9a-f]{64}",n) for n in nonces),"nonce count or encoding")
    records=Path(records)
    header=parse((records.parent/"reservation.json").read_bytes())
    finished=parse((records.parent/"finished.json").read_bytes())
    require(header["Domain"]==DOMAIN and header["Reservation"]==p["Reservation"] and header["Clock"]=="CLOCK_MONOTONIC","header")
    require(header["PlanSHA256"]==finished["PlanSHA256"]==sha256 and header["Count"]==finished["Count"]==N,"incomplete run")
    require(all(type(x) is int for x in [header["StartedUTC"],finished["EndedUTC"],header["Expires"]]) and
            header["StartedUTC"]<=finished["EndedUTC"]<=header["Expires"]<=header["StartedUTC"]+300,"expired or inverted window")
    rows=[parse(s) for s in records.read_bytes().splitlines()]
    require(len(rows)==N,"expected exactly 1000 raw records")
    name=key_name or rows[0]["KeyName"]
    commitment=binding or rows[0]["Binding"]
    require(re.fullmatch("000b[0-9a-f]{64}",name) and re.fullmatch("[0-9a-f]{64}",commitment),"key name and binding encoding")
    seen=set()
    times=[]
    last=0
    for i,r in enumerate(rows,1):
        require(type(r["Index"]) is int and r["Index"]==i and r["Valid"] is True and
                r["Domain"]==DOMAIN and r["Reservation"]==p["Reservation"] and r["Nonce"]==nonces[i-1] and
                r["PlanSHA256"]==sha256 and r["KeyName"]==name and r["Binding"]==commitment,"slot identity")
        h=challenge(sha256,name,commitment,nonces[i-1],i)
        require(r["Digest"]==h and re.fullmatch("[0-9a-f]{128}",r["Signature"]) and r["Signature"] not in seen,"signed challenge")
        seen.add(r["Signature"])
        sig=bytes.fromhex(r["Signature"])
        first,second=int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")
        require(0<first<ORDER and 0<second<=ORDER//2,"invalid or noncanonical ECDSA")
        k.verify(utils.encode_dss_signature(first,second),bytes.fromhex(h),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        a,b,dt=r["StartNS"],r["EndNS"],r["ElapsedNS"]
        require(all(type(v) is int for v in (a,b,dt)) and last<=a<b and b-a==dt,"monotonic timing")
        times.append(dt)
        last=b
    times.sort()
    require(last-rows[0]["StartNS"]<=(1+finished["EndedUTC"]-header["StartedUTC"])*10**9,"timing outside controller window")
    return dict(scope="supplement signature and timing replay",reservation=p["Reservation"],plan_sha256=sha256,
                key_name=name,binding=commitment,context_pins_supplied=(binding is not None and key_name is not None),
                count=len(times),clock="CLOCK_MONOTONIC",unit="ns",minimum=times[0],mean=statistics.mean(times),
                median=statistics.median(times),p95=times[math.ceil(.95*N)-1],p99=times[math.ceil(.99*N)-1],
                maximum=times[-1],receipt_sha256=digest(records.read_bytes()))
if __name__=="__main__":
    cli=argparse.ArgumentParser()
    subs=cli.add_subparsers(dest="command",required=True)
    for name in ("create","check"):
        s=subs.add_parser(name)
        s.add_argument("--point",required=True)
        s.add_argument("--plan",required=True,type=Path)
        if name=="create":s.add_argument("--reservation",required=True)
        else:
            s.add_argument("--records",required=True,type=Path)
            s.add_argument("--sha256",required=True)
            s.add_argument("--binding")
            s.add_argument("--key-name")
    args=cli.parse_args()
    if args.command=="create":print(freeze(args.reservation,args.point,args.plan))
    else:print(json.dumps(verify(args.point,args.plan,args.sha256,args.records,binding=args.binding,key_name=args.key_name),sort_keys=True))
