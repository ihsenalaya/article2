"""Byte-preserving export of closed JSON streams. No SSH or credential files."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
from collect import HOSTS, PEERS, PHASES, bursts, require


def names():
    yield "hosts.json"
    for phase in PHASES:
        for host in HOSTS:
            yield f"{phase}-{host}.jsonl"
        for j in range(bursts(phase)[0]):
            yield f"{phase}-{j}-pilot.json"
            for node in PEERS:
                yield f"{phase}-{j}-{node}.jsonl"


def pack(root,dest):
    require(set(p.name for p in root.iterdir())==set(names()),"Unexpected input inventory")
    dest.mkdir()
    ledger = []
    for name in sorted(names()):
        raw = (root/name).read_bytes()
        ledger.append(sha256(raw).hexdigest()+"  "+name+"\n")
        with (dest/(name+".gz")).open("xb") as f:
            with gzip.GzipFile(filename="",mode="wb",fileobj=f,mtime=0) as g:
                g.write(raw)
    (dest/"uncompressed.sha256").write_text("".join(ledger))


def unpack(src,out):
    ledger=(src/"uncompressed.sha256").read_text().splitlines()
    require(len(ledger)==len(set(names())), "Incomplete ledger")
    out.mkdir()
    for entry,name in zip(ledger,sorted(names())):
        raw = gzip.decompress((src/(name+".gz")).read_bytes())
        require(entry==sha256(raw).hexdigest()+"  "+name,"Byte mismatch "+name)
        with (out/name).open("xb") as f:
            f.write(raw)


if __name__=="__main__":
    {"pack":pack,"unpack":unpack}[sys.argv[1]](Path(sys.argv[2]),Path(sys.argv[3]))
