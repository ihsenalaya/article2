"""Check a frozen D1 functional checkout and its independently regenerated result files."""
import argparse
import hashlib
from pathlib import Path

HERE=Path(__file__).resolve().parent


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def index(folder):
    return {f.relative_to(folder).as_posix():digest(f) for f in sorted(folder.rglob("*"))
            if f.is_file() and "__pycache__" not in f.parts}


def verify(root, other=None):
    records={}
    for line in (root/"SHA256SUMS").read_text(encoding="utf-8").splitlines():
        expected,name=line.split("  ",1)
        if name in records or not (root/name).resolve().is_relative_to(root.resolve()):
            raise ValueError(name)
        records[name]=expected
    actual={k:v for k,v in index(root).items() if k!="SHA256SUMS" and
            not (k.startswith("checkpoints/") and k.endswith(".json"))}
    if not records or actual!=records or "results/closure.json" not in actual:
        raise ValueError("unindexed, corrupted or missing evidence")
    print(len(records),"SHA-256 digests verified")
    if other is not None:
        before=index(root/"results")
        after=index(other)
        if after!=before:
            raise ValueError(sorted(k for k in set(before)|set(after) if before.get(k)!=after.get(k)))
        print(len(before),"files reproduced byte for byte")


if __name__=="__main__":
    options=argparse.ArgumentParser(description=__doc__)
    options.add_argument("other",type=Path,nargs="?")
    verify(HERE,options.parse_args().other)
