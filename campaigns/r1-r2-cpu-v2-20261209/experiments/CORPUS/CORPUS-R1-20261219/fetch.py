"""Prepare ten data files from the pinned public revisions. No checkout or execution."""
import argparse
import csv
import hashlib
from pathlib import Path, PurePosixPath
import subprocess as sp
import tempfile
from sources import PINS

HERE=Path(__file__).resolve().parent


def export(dest, cache=None):
    if dest.exists():
        raise ValueError("use a new destination")
    with (HERE/"results/sources.csv").open(newline="",encoding="utf-8") as f:
        rows=list(csv.DictReader(f))
    expected={name:rev for name,rev,_,_ in PINS}
    if len(rows)!=10 or {r["repository"] for r in rows}!=set(expected):
        raise ValueError("file inventory")
    items={}
    with tempfile.TemporaryDirectory() as working:
        for project,revision in expected.items():
            short=project.split("/")[-1]
            root=(cache or Path(working))/short
            if cache is None:
                sp.run(["git","init","-q",str(root)],check=True)
                sp.run(["git","-C",str(root),"remote","add","origin","https://github.com/"+project+".git"],check=True)
                sp.run(["git","-C",str(root),"config","remote.origin.promisor","true"],check=True)
                sp.run(["git","-C",str(root),"config","remote.origin.partialclonefilter","blob:none"],check=True)
                sp.run(["git","-C",str(root),"fetch","--quiet","--depth=1","--filter=blob:none",
                        "--no-tags","origin",revision],check=True)
            for row in rows:
                if row["repository"]!=project:
                    continue
                path=PurePosixPath(row["path"])
                if (revision!=row["revision"] or path.is_absolute() or ".." in path.parts
                        or path.suffix not in (".yaml",".md") or "\\" in str(path)):
                    raise ValueError("unexpected file reference")
                cmd=["git","-C",str(root)]
                if cache is not None:
                    cmd.append("--no-lazy-fetch")
                raw=sp.check_output(cmd+["cat-file","blob",revision+":"+str(path)])
                if len(raw)!=int(row["size"]) or hashlib.sha256(raw).hexdigest()!=row["sha256"]:
                    raise ValueError("source content mismatch")
                items[Path(short)/path]=raw
    if len(items)!=10:
        raise ValueError("duplicate or missing file")
    dest.mkdir(parents=True)
    for path,raw in items.items():
        p=dest/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(raw)
    print("Verified",len(items),"source files")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dest",type=Path)
    cli.add_argument("--cache",type=Path,help="read existing Git objects without network access")
    args=cli.parse_args()
    export(args.dest,args.cache)
