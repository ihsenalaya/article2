"""Offline export of a completed vTPM supplement, and public replay.

The controller verifies the hardware identity privately. Export reconstructs
an allowlist of public fields. The signed digest and signature are verbatim.
No cloud operations, SSH, publication or raw tree traversal.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent/"measure"))
import validate as v
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

SCHEMA="RuntimeGuard/E10/signature-public/v1"
FILES=("manifest.json","signatures.jsonl","statistics.json")
def need(ok,message):
    if not ok:
        raise ValueError(message)

def read(folder,name):
    f=folder/name
    need(f.is_file() and not f.is_symlink(),"missing or indirect evidence")
    return f.read_bytes()

def dump(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"

def exact(x,names):
    need(type(x) is dict and set(x)==set(names.split()),"unexpected schema")

def hexfield(x,n=64):
    need(type(x) is str and len(x)==n and re.fullmatch("[0-9a-f]+",x),"invalid hex value")
    return bytes.fromhex(x)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def checksum_table(files):
    return "".join(sha(files[k])+"  "+k+"\n" for k in sorted(files)).encode()

def save_public(out,files):
    need(not out.exists() and not out.is_symlink(),"new export path required")
    out.parent.mkdir(parents=True,exist_ok=True)
    # No raw material goes to staging. Publish a checked directory atomically.
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        staging=Path(temp)/"public"
        staging.mkdir()
        for name,body in files.items():
            (staging/name).write_bytes(body)
        (staging/"SHA256SUMS").write_bytes(checksum_table(files))
        result=replay(staging)
        staging.rename(out)
    return result

def clock_fields():
    return dict(clock="CLOCK_MONOTONIC",unit="ns",reference="first Sign start",
                clock_resolution_ns=None,absolute_error_bound_ns=None,interhost_subtraction=False,
                timing_signed=False)

def replay_rows(m,body):
    exact(m,"schema domain public_point plan_sha256 private_rows_sha256 tool_sha256 count algorithm timing")
    need(m["schema"]==SCHEMA and m["domain"]==v.DOMAIN and type(m["count"]) is int and m["count"]==v.N
         and m["algorithm"]=="ECDSA-P256-SHA256" and dump(m["timing"])==dump(clock_fields()),"wrong signing scope")
    for k in ("plan_sha256","private_rows_sha256","tool_sha256"):
        hexfield(m[k])
    key=v.key(m["public_point"])
    lines=body.splitlines(keepends=True)
    need(len(lines)==v.N,"incomplete signature inventory")
    nonces,digests,signatures=set(),set(),set()
    last=0
    times=[]
    for i,line in enumerate(lines,1):
        row=v.parse(line)
        exact(row,"index nonce digest signature start_ns end_ns elapsed_ns")
        need(dump(row)==line and type(row["index"]) is int and row["index"]==i,"wrong sequence")
        nonce=hexfield(row["nonce"])
        digest=hexfield(row["digest"])
        sig=hexfield(row["signature"],128)
        need(nonce not in nonces and digest not in digests and sig not in signatures,"reused record")
        nonces.add(nonce)
        digests.add(digest)
        signatures.add(sig)
        r,s=int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")
        need(0<r<v.ORDER and 0<s<=v.ORDER//2,"invalid or noncanonical ECDSA")
        key.verify(utils.encode_dss_signature(r,s),digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        a,b,dt=row["start_ns"],row["end_ns"],row["elapsed_ns"]
        need(all(type(x) is int for x in (a,b,dt)) and (i!=1 or a==0) and last<=a<b and b-a==dt,"clock order")
        times.append(dt)
        last=b
    need(last<=301*10**9,"elapsed time exceeds maximum profile lifetime")
    times.sort()
    return dict(count=len(times),unit="ns",minimum=times[0],mean=statistics.mean(times),
                median=statistics.median(times),p95=times[math.ceil(.95*v.N)-1],
                p99=times[math.ceil(.99*v.N)-1],maximum=times[-1],stream_span_ns=last,
                verified="P-256 signatures over recorded digests, uniqueness, ordering and timing arithmetic",
                private_only="TPM certification, nonce-to-digest derivation and raw timing provenance")

def export(source,out):
    need(not source.is_symlink(),"direct evidence directory required")
    meta=v.parse(read(source,"reserved.json"))
    exact(meta,"reservation key_name binding algorithm point plan_sha256 tool_sha256")
    need(meta["algorithm"]=="ECDSA-P256-SHA256","wrong private signing algorithm")
    hexfield(meta["tool_sha256"])
    raw=read(source,"signatures.jsonl")
    for name in ("reservation.json","finished.json","bench.json"):
        read(source,name)
    checked=v.verify(meta["point"],source/"bench.json",meta["plan_sha256"],source/"signatures.jsonl",
                     binding=meta["binding"],key_name=meta["key_name"])
    need(checked["receipt_sha256"]==sha(raw) and checked["reservation"]==meta["reservation"]
         and checked["context_pins_supplied"] is True and dump(checked)==dump(v.parse(read(source,"summary.json"))),
         "missing or inconsistent private replay")
    rows=[v.parse(l) for l in raw.splitlines()]
    origin=rows[0]["StartNS"]
    m=dict(schema=SCHEMA,domain=v.DOMAIN,public_point=meta["point"],plan_sha256=meta["plan_sha256"],
           private_rows_sha256=sha(raw),tool_sha256=meta["tool_sha256"],count=v.N,
           algorithm="ECDSA-P256-SHA256",timing=clock_fields())
    body=b"".join(dump(dict(index=r["Index"],nonce=r["Nonce"],digest=r["Digest"],signature=r["Signature"],
                        start_ns=r["StartNS"]-origin,end_ns=r["EndNS"]-origin,elapsed_ns=r["ElapsedNS"]))
                  for r in rows)
    stats=replay_rows(m,body)
    need(all(stats[k]==checked[k] for k in ("count","minimum","mean","median","p95","p99","maximum")),
         "private and public summaries disagree")
    return save_public(out,dict(zip(FILES,(dump(m),body,dump(stats)))))

def replay(folder):
    need(folder.is_dir() and not folder.is_symlink() and
         {p.name for p in folder.iterdir()}==set(FILES)|{"SHA256SUMS"},"unexpected export contents")
    files={k:read(folder,k) for k in FILES}
    need(checksum_table(files)==read(folder,"SHA256SUMS"),"checksum mismatch")
    m=v.parse(files["manifest.json"])
    need(dump(m)==files["manifest.json"],"noncanonical manifest")
    stats=replay_rows(m,files["signatures.jsonl"])
    need(dump(stats)==files["statistics.json"],"incorrect statistics")
    return stats

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest="command",required=True)
    sub=modes.add_parser("export")
    sub.add_argument("source",type=Path)
    sub.add_argument("public",type=Path)
    modes.add_parser("replay").add_argument("public",type=Path)
    args=cli.parse_args()
    result=export(args.source,args.public) if args.command=="export" else replay(args.public)
    print(json.dumps(result,sort_keys=True))
