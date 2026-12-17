"""Resource-limited local replay. Uses installed tools and the Go module cache."""
import json, os, re, subprocess, sys
from audit import ROOT,require
from run import REPO

env=dict(os.environ,GOPROXY="off",GOTOOLCHAIN="local",GOMAXPROCS="1",GOMEMLIMIT="128MiB",
         GOFLAGS="-mod=readonly -p=1",GOWORK="off",PYTHONDONTWRITEBYTECODE="1")
def execute(cmd):
    proc=subprocess.run(cmd,cwd=REPO,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=420)
    data=proc.stdout.decode("utf-8",errors="replace")
    if proc.returncode:
        print(data[-1800:])
        raise RuntimeError("failed "+str(cmd[0]))
    return data

def regressions():
    results={}
    for name,args in [
        ("operator",["operator","./pkg/token","./pkg/evidence","./cmd/verify-evidence"]),
        ("controller",["operator","-run","^TestApply","./internal/controller"]),
        ("agent",["ebpf-agent","./internal/policy","./internal/trustverify"])
    ]:
        out=execute(["go","-C",args[0],"test","-count=1","-vet=off","-v",*args[1:]])
        passed=sorted(re.findall(r"^--- PASS: ([^ ]+) ",out,re.M))
        require("--- SKIP:" not in out and passed,"skip or no tests")
        results[name]=passed
        print(name,len(passed),"Go tests",flush=True)
    require(sum(len(r) for r in results.values())==54,"top level count")
    out=execute([sys.executable,"-B","-m","unittest","discover","-s",str(ROOT),"-p","test_*.py","-v"])
    py=sorted(re.findall(r"^(test_\w+) .*? \.\.\. ok",out,re.M))
    require(len(py)==33,"Python test count")
    results["device_controls"]=py
    print(len(py),"Python tests",flush=True)
    return results

if __name__=="__main__":
    require(regressions()==json.loads((ROOT/"evidence/regressions.json").read_bytes()),"test inventory drift")
    print(execute([sys.executable,"-B",str(ROOT/"run.py")]).strip())
