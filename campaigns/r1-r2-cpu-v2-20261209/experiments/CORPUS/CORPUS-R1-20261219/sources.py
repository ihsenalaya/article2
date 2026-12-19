"""Inspect candidate project snapshots or inventory the original ZIP without executing or extracting it."""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import zipfile

PINS=[
 ("kubearmor/policy-templates","38005efe72fc72a7bfbe806cedd18cd2b3d681d3","metadata.yaml",
  "562301e14ddc63eee368edf4d17fa3fa84c8609cd3843931c5e9371352ab3d8a"),
 ("cilium/tetragon","33d1104e370d16ba00654ed3d09e98c0848907d3","docs/content/en/docs/policy-library/observability/_index.md",
  "29ff7f0ebe7bdd78ac2a854be2d4404d66854c2e1d24be4ae02ae3f7aa8eb594"),
 ("falcosecurity/rules","e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428","rules/falco_rules.yaml",
  "30a1a60263ab97650c851011468da03b17fc0096a7cfa3b6686eba5de73b865b"),
]


def verify(root):
    for project,revision,name,expected in PINS:
        folder=root/project.rsplit("/",1)[1]
        data=subprocess.check_output(["git","--no-lazy-fetch","cat-file","blob",revision+":"+name],cwd=folder)
        if hashlib.sha256(data).hexdigest()!=expected:
            raise ValueError("Content mismatch for "+project)
        yield [project,revision,name,len(data),expected]


def contents(path):
    with path.open("rb") as f:
        print("ZIP SHA256",hashlib.file_digest(f,"sha256").hexdigest(),file=sys.stderr)
    with zipfile.ZipFile(path) as archive:
        for index,member in enumerate(archive.infolist()):
            if member.is_dir():
                continue
            yield [index,member.filename,member.file_size,member.compress_size,f"{member.CRC:08x}"]


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    source=cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--snapshots",type=Path)
    source.add_argument("--archive",type=Path)
    args=cli.parse_args()
    w=csv.writer(sys.stdout,lineterminator="\n")
    if args.snapshots:
        result=list(verify(args.snapshots))
        w.writerow(["repository","candidate_revision","entry_point","bytes","sha256"])
    else:
        result=list(contents(args.archive))
        w.writerow(["index","member","bytes","compressed_bytes","crc32"])
    w.writerows(result)
