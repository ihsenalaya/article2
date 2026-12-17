"""Read only public safetensors headers. No tensor loading, execution or inference."""
import argparse, hashlib, json, math
from pathlib import Path
from urllib.request import Request, urlopen

from h0 import check, MODEL
from preflight import strict_load

def audit(index,headers):
    files={x["name"]:x for x in MODEL["files"] if x.get("sha256")}
    result={}
    mapping={}
    total=0
    check(set(headers)==set(files) and len(files)==4,"header set")
    for name,file in files.items():
        raw=headers[name]
        length=int.from_bytes(raw[:8],"little")
        check(0<length<=65536 and len(raw)==8+length,"header size")
        entries=strict_load(raw[8:])
        entries.pop("__metadata__",None)
        check(entries,"empty header")
        pos=0
        for key,row in sorted(entries.items(),key=lambda kv:kv[1]["data_offsets"][0]):
            check(key not in mapping,"duplicate tensor")
            start,end=row["data_offsets"]
            check(type(start) is int and type(end) is int and start==pos and end>start,"offset discontinuity")
            check(row["dtype"]=="BF16" and all(type(n) is int and n>0 for n in row["shape"]),"dtype or shape")
            check(math.prod(row["shape"])*2==end-start,"shape size")
            mapping[key]=name
            pos=end
        check(pos+len(raw)==file["size"],"blob size")
        total+=pos
        result[name]=dict(header_sha256=hashlib.sha256(raw).hexdigest(),tensors=len(entries),bf16_bytes=pos)
    check(mapping==index["weight_map"] and total==index["metadata"]["total_size"],"index disagreement")
    return dict(model_revision=MODEL["revision"],headers=result,tensors=len(mapping),bf16_bytes=total,
                full_shard_integrity=False,hardware_execution=False)

def fetch(out):
    base="https://huggingface.co/"+MODEL["name"]+"/resolve/"+MODEL["revision"]+"/"
    out.mkdir(parents=True,exist_ok=True)
    for entry in MODEL["files"]:
        if entry.get("sha256"):
            # Never request tensor data. The first 8 bytes give the header length.
            raw=b""
            for start in [0,8]:
                end=7 if not start else int.from_bytes(raw,"little")+7
                check(end<=65543,"oversized header")
                req=Request(base+entry["name"],headers={"Range":f"bytes={start}-{end}"})
                with urlopen(req,timeout=20) as r:
                    check(r.status==206 and r.headers.get("Content-Range")==f"bytes {start}-{end}/{entry['size']}","range mismatch")
                    raw+=r.read(end-start+2)
                    check(len(raw)==end+1,"short header")
            (out/(entry["name"]+".header")).write_bytes(raw)
        elif entry["name"]=="model.safetensors.index.json":
            with urlopen(base+entry["name"],timeout=20) as r:
                body=r.read(entry["size"]+1)
            check(len(body)==entry["size"] and hashlib.sha1(b"blob "+str(len(body)).encode()+b"\0"+body).hexdigest()==entry["git_blob"],"index pin")
            (out/entry["name"]).write_bytes(body)

def replay(out):
    index=(out/"model.safetensors.index.json").read_bytes()
    pin=next(x for x in MODEL["files"] if x["name"]=="model.safetensors.index.json")
    check(hashlib.sha1(b"blob "+str(len(index)).encode()+b"\0"+index).hexdigest()==pin["git_blob"],"index pin")
    headers={p.stem:p.read_bytes() for p in out.glob("*.safetensors.header")}
    return audit(strict_load(index),headers)

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("out",type=Path)
    cli.add_argument("--public-headers",action="store_true")
    args=cli.parse_args()
    if args.public_headers:fetch(args.out)
    print(json.dumps(replay(args.out),indent=2,sort_keys=True))
