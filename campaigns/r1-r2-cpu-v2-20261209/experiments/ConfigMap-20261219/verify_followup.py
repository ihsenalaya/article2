"""Audit the readmission record, frozen files, slot coverage and reproduced output offline."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import independent
import reconcile
from prepare import HERE


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(folder, *args):
    subprocess.run([sys.executable, "-B", *args], cwd=folder, check=True)


def check_interruption():
    d=HERE/"D1"
    old=d/"interrupted/20261219T111131Z-split"
    folder,=list(old.glob("attempts/*"))
    result=independent.read(folder/"result.json")
    require(result["phase"]=="pilot" and result["status"]=="complete" and result["count"]==1,
            "interrupted-session roster")
    command(d, "-c", """import replay,sys
from pathlib import Path
f=Path(sys.argv[1])
replay.process(f,replay.load(f/'plan.json'),replay.load(f/'result.json'))""",str(folder))
    final=json.loads((old/"power.jsonl").read_bytes().splitlines()[-1])
    require(final["interrupted"] and final["totals"]["pending"] is None
            and len(final["confirmed"])==4 and set(final["confirmed"].values())=={"PowerState/deallocated"},
            "interrupted-session release")
    for session in sorted((d/"sessions").iterdir()):
        row=independent.read(session/"prior-staging.json")
        require(row["previous"]==old.name and final["utc"]<row["utc"] and
                set(row["hosts"])=={"runtimeguard-pilot","runtimeguard-worker-a","runtimeguard-worker-b"},
                "prior staging inventory")
        for host,record in row["hosts"].items():
            if record["status"]=="absent":
                continue
            names={"clocks_legacy.py","probe_private_clocks.py","replay_private_clocks.py"}
            if host!="runtimeguard-pilot":
                names.add("scope_read.py")
            expected=independent.read(old/"setup.json")["sources"]
            require(record["status"]=="verified and cleared" and
                    record["sha256"]=={k:expected[k] for k in names}, "recovered staging")
    print("Interrupted calibration verified separately", flush=True)


def verify(experiments):
    records={}
    for line in (HERE/"SHA256SUMS").read_text(encoding="utf-8").splitlines():
        sha,name=line.split("  ",1)
        require(name not in records,"duplicate top-level file")
        records[name]=sha
    actual={p.name:digest(p) for p in HERE.iterdir() if p.is_file() and p.name!="SHA256SUMS"}
    actual.update({s+"/SHA256SUMS":digest(HERE/s/"SHA256SUMS") for s in ("D1","E4")})
    require(records==actual,"follow-up manifest")
    check_interruption()
    with tempfile.TemporaryDirectory() as working:
        tmp=Path(working)
        for study in ("D1","E4"):
            command(HERE/study,"replay.py",str(tmp/study))
            command(HERE/study,"integrity.py",str(tmp/study))
            report=independent.audit(HERE,study)
            require(report["results_crosschecked"],"independent counts")
            print(study,dict(report["totals"]),flush=True)
        for name,rows in [("summary.csv",list(reconcile.summarize(experiments))),
                          ("capacity_audit.csv",reconcile.checks())]:
            reconcile.write(tmp/name,rows)
            require((tmp/name).read_bytes()==(HERE/name).read_bytes(),name)
    print("All checks passed")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiments",type=Path,default=HERE.parent)
    verify(parser.parse_args().experiments)
