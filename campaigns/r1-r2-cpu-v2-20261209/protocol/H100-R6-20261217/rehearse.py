"""Unprivileged Linux-only CPU replay. Outputs contain no private inputs or key material."""
import argparse,datetime,json,os,platform,sys,tempfile
from pathlib import Path
import cryptography
from lab_bao import HERE,binaries,check
import process_gate,transit,watchdog_lab

def normal(record):
    # Only observations involving time vary across this comparison.
    return dict(transit=record["transit"],
        gates=[{k:v for k,v in x.items() if not k.endswith("_ns")} for x in record["gates"]],
        watchdog=[{k:v for k,v in x.items() if k!="elapsed_s"} for x in record["watchdog"]])

def main():
    cli=argparse.ArgumentParser()
    cli.add_argument("--assets",type=Path,required=True)
    cli.add_argument("--bin",type=Path,required=True)
    cli.add_argument("--out",type=Path,required=True)
    args=cli.parse_args()
    check(sys.platform=="linux" and os.geteuid()!=0,"unprivileged Linux required")
    check(not args.out.exists(),"output already exists")
    os.umask(0o077)
    metadata=dict(time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        python=platform.python_version(),cryptography=cryptography.__version__,
        linux=platform.release(),binaries=json.loads((args.bin/"build.json").read_bytes()),
        hardware_verified=False,azure_invoked=False,live_k3s=False,approval=False,
        kernel_map_tested=False,openbao_service=True,opa_cli=True,synthetic_gpu=True,real_cloud_stop=False)
    with tempfile.TemporaryDirectory(prefix="rg6-",dir="/tmp") as name:
        work=Path(name)
        metadata["services"]=binaries(args.assets.resolve(),work)
        service=transit.run_linux(work,args.bin.resolve())
        print("Signed D, native P, 34 assignment cases and synthetic T verified",flush=True)
        gates=process_gate.exercise(work)
        check(len(gates)==9 and sum(r["marker"] for r in gates)==1,"startup coverage")
        print("Positive marker observed after confirmation. No marker in eight negative cases.",flush=True)
        shutdown=watchdog_lab.exercise(work)
        check(len(shutdown)==7 and all(x["child_stopped"] for x in shutdown),"watchdog coverage")
        print("Seven independent guardian outcomes verified against disposable local processes.",flush=True)
    check(not work.exists(),"ephemeral data still present")
    record=dict(metadata=metadata,transit=service,gates=gates,watchdog=shutdown)
    with args.out.open("x",encoding="utf-8") as f:json.dump(record,f,sort_keys=True,indent=2);f.write("\n")
    ref=HERE/"evidence/rehearsal.json"
    if ref.is_file() and args.out.resolve()!=ref.resolve():
        check(normal(record)==normal(json.loads(ref.read_bytes())),"normalized observations differ")
        print("Normalized observations match.")
    print("Private working directory removed. No H0 or E10 data.",flush=True)

if __name__=="__main__":main()
