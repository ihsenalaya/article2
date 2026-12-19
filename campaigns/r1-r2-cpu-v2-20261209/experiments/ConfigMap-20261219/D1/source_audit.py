"""Map recorded Python source digests to the confirmed Git checkpoints."""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess as sp
from functools import lru_cache
import json
from design import need

HERE=Path(__file__).resolve().parent
COLLECT={"design.py","lab.py","decisions.py","transport.py","peer.py","run.py","power.py","lease.py",
         "clocks_legacy.py","probe_private_clocks.py","replay_private_clocks.py","assessment.py",
         "scope_read.py","verify.py","report_check.py"}


def audit(root,output):
    def git(*args):
        return sp.check_output(["git",*args],cwd=root)
    prefix=git("rev-parse","--show-prefix").decode().strip()
    with (root/"publication.csv").open(encoding="utf-8") as f:
        checkpoints=[row["sha"] for row in csv.DictReader(f)]

    @lru_cache(None)
    def snapshot(sha):
        rows=git("ls-tree",sha,".").decode().splitlines()
        return {r.split("\t")[1]:r.split()[2] for r in rows if r.endswith(".py")}

    @lru_cache(None)
    def digest(blob):
        return hashlib.sha256(git("cat-file","blob",blob)).hexdigest() if blob else ""

    def source(sha,name):
        return digest(snapshot(sha).get(name) or snapshot(sha).get(prefix+name))

    rows=[]
    for session in sorted((root/"sessions").iterdir()):
        for file in [session/"setup.json",*sorted(session.glob("attempts/*/start.json"))]:
            data=json.loads(file.read_bytes())
            revision=data.get("revision") or data["source"]
            need(revision in checkpoints,"unconfirmed source revision")
            need(COLLECT<=set(data["sources"]),"collector inventory")
            for name,actual in sorted(data["sources"].items()):
                published=source(revision,name)
                same=published==actual
                receipt=revision if same else next((sha for sha in checkpoints if source(sha,name)==actual),"")
                need(receipt,"unpublished source "+name)
                rows.append(dict(session=session.name,attempt=data.get("id","setup"),phase=data.get("phase","setup"),
                     source=name,acquisition=name in COLLECT,supplement=name in ("export_watch.py","stream_check.py"),
                     revision=revision,observed_sha256=actual,
                     committed_sha256=published,matches=same,archived_at=receipt))
    with output.open("x",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(len(rows),"recorded digests mapped.",sum(not r["matches"] for r in rows),"different at last checkpoint,",
          sum(r["acquisition"] and not r["matches"] for r in rows),"in acquisition files.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=HERE)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    audit(args.root,args.output)
