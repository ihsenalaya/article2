"""Recompute LEGACY metrics from the registered schedule and public raw archives."""
import argparse, csv, hashlib, json, pathlib, tarfile, tempfile, sys
from pathlib import Path
def check(ok,why):
    if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def get(p):return json.loads(p.read_bytes())
def export(d,target):
    raw=d/'raw.tar.gz'
    index=get(d/'manifest.json')
    check(digest(raw.read_bytes())==index['sha256'],str(raw))
    seen={}
    with tarfile.open(raw,'r:gz') as f:
        for member in f:
            path=target/member.name
            check(member.isfile() and path.resolve().is_relative_to(target.resolve()) and not path.exists(),'unsafe archive')
            data=f.extractfile(member).read()
            seen[member.name]=digest(data)
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(data)
    check(seen==index['members'],'archive index')
