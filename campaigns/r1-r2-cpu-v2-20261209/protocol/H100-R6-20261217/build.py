"""Cross-build Linux CPU rehearsal executables from the local sources, offline."""
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[3]
R4=HERE.parent/"H100-R4-20261217"

def build(out):
    out.mkdir(parents=True,exist_ok=False)
    env=dict(os.environ,GOOS="linux",GOARCH="amd64",CGO_ENABLED="0",GOTOOLCHAIN="local",
             GOPROXY="off",GOWORK="off",GOTELEMETRY="off",GOMAXPROCS="1",GOMEMLIMIT="100MiB",
             GOFLAGS="-mod=readonly -p=1")
    def go(module,*args):
        subprocess.run(["go","-C",module,*args],check=True,cwd=REPO,env=env,timeout=420)
    bins={}
    for name,module,pkg,overlay in (
        ("decision","operator","cmd/gpu-decision",None),
        ("controller","operator","internal/controller","controller_test.go.txt"),
        ("worker","ebpf-agent","internal/trustverify","agent_test.go.txt"),
        ("report","operator","cmd/verify-evidence","evidence_test.go.txt"),
        ("gpu","ebpf-agent","internal/gpugate",None),
        ("agent","ebpf-agent","cmd/agent",None)):
        path=out/name
        print("building",name,flush=True)
        if name=="decision":
            go(module,"build","-o",path,"./"+pkg)
        else:
            with tempfile.TemporaryDirectory() as work:
                args=[]
                if overlay:
                    target=REPO/module/pkg/"r6_cpu_fixture_test.go"
                    if target.exists():raise ValueError("unexpected fixture file")
                    f=Path(work)/"overlay.json"
                    f.write_text(json.dumps({"Replace":{str(target):str(R4/overlay)}}))
                    args=["-overlay",f]
                go(module,"test","-c","-vet=off",*args,"-o",path,"./"+pkg)
        with path.open("rb") as f:bins[name]=hashlib.file_digest(f,"sha256").hexdigest()
    (out/"build.json").write_text(json.dumps(bins,sort_keys=True,indent=2)+"\n")

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("out",type=Path)
    build(cli.parse_args().out.absolute())
