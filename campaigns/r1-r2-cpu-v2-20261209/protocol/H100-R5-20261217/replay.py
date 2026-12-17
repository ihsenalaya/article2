"""Offline suite. A local Go module cache must already exist. Never contacts a provider."""
import os,pathlib,re,subprocess,sys,tempfile
base=pathlib.Path(__file__).resolve().parent
repo=base.parents[3]
platform=base.parent/"HCPU-Trust-20261217"/"platform"
env=dict(os.environ,GOTOOLCHAIN="local",GOPROXY="off",GOWORK="off",GOTELEMETRY="off",
         GOFLAGS="-mod=readonly -p=1",GOMAXPROCS="1",GOMEMLIMIT="128MiB",PYTHONDONTWRITEBYTECODE="1")
def execute(cmd,environment=env):
    p=subprocess.run(cmd,cwd=repo,env=environment,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=600)
    text=p.stdout.decode("utf8",errors="replace")
    if p.returncode or "--- SKIP" in text or "skipped=" in text:
        print(text[-1300:])
        raise RuntimeError("replay failed")
    return text

def main():
    print(execute(["go","version"]).strip(),flush=True)
    tests=execute([sys.executable,"-B",base/"test_r5.py","-v"])
    if "Ran 46 tests" not in tests or not tests.strip().endswith("OK"):raise ValueError("Python coverage")
    print("46 offline hook, shutdown and input tests passed",flush=True)
    def gotest(*args):
        return execute(["go","-C",platform,"test","-count=1","-vet=off","-v",*args])
    a=gotest("./...")
    b=gotest(base/"assignment.go",base/"assignment_test.go")
    if len(re.findall("^--- PASS:",a,re.M))!=5 or b.count("PASS: TestVerificationBoundary/")!=14:
        raise ValueError("verifier coverage")
    print("5 top-level HCPU tests and 14 mapping and signature rejection cases passed",flush=True)
    with tempfile.TemporaryDirectory() as work:
        out=pathlib.Path(work)
        linux=dict(env,GOOS="linux",GOARCH="amd64",CGO_ENABLED="0")
        execute(["go","-C","ebpf-agent","build","-o",out/"agent","./cmd/agent"],linux)
        execute(["go","-C","ebpf-agent","test","-c","-vet=off","-o",out/"agent.test","./cmd/agent"],linux)
        print("Linux amd64 agent and test binary compiled. No kernel tests executed.",flush=True)
    text=execute([sys.executable,"-B",base/"integration.py"])
    print(text.strip())
    print("16 signed assignment and OCI consistency cases matched. No hardware authorization.")

if __name__=="__main__":main()
