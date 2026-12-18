"""A device-event-only logging overlay, for controlled H0 commissioning."""
import shutil,hashlib, json, os, sys, subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"H100-R7-20261217/environment"))
from package_h0 import image,REPO,put
path=Path(sys.argv[1]).resolve()
root=path/"source"
for m in ("ebpf-agent","operator"):
    shutil.copytree(REPO/m,root/m,dirs_exist_ok=True,ignore=shutil.ignore_patterns(".git","*.exe","vendor","__pycache__"))
obj=path/"agent_x86_bpfel.o"
shutil.copyfile(obj,root/"ebpf-agent/internal/bpfobjs/agent_x86_bpfel.o")
source=root/"ebpf-agent/cmd/agent/main.go"
raw=source.read_text()
needle="func (a *accumulator) handle(e bpfobjs.AgentEvent) {"
if raw.count(needle)!=1:raise RuntimeError("source drift")
insert=r"""
    if e.Type==4 {
        path := make([]byte,0,len(e.Path))
        for _,c := range e.Path { if c==0 {break}; path=append(path,byte(c)) }
        if string(path)=="/dev/nvidia0" {
            fmt.Printf("H0_DEVICE %d %d %d %d %d %d /dev/nvidia0\n",e.TimestampNs,e.CgroupId,e.Tgid,e.Pid,e.HookMode,e.Decision)
        }
    }
"""
dest=path/"agent-source.go"
put(dest,raw.replace(needle,needle+insert).encode())
overlay=path/"device-overlay.json"
put(overlay,json.dumps({"Replace":{str(source):str(dest)}}).encode())
exe=path/"images/agent-abi4"
exe.parent.mkdir(exist_ok=True,parents=True)
subprocess.run(["go","build","-mod=readonly","-trimpath","-p=1","-buildvcs=false","-overlay="+str(overlay),
                "-ldflags=-s -w -buildid=","-o",str(exe),"./cmd/agent"],cwd=root/"ebpf-agent",check=True,
               env=dict(os.environ,GOOS="linux",GOARCH="amd64",CGO_ENABLED="0",GOWORK="off",GOTOOLCHAIN="local",
                        GOMEMLIMIT="420MiB",GOMAXPROCS="1",GOPROXY="off"))
meta=image(path,"agent-abi4","0:0")
meta["overlay_source_sha256"]=hashlib.sha256(dest.read_bytes()).hexdigest()
if obj.read_bytes() not in exe.read_bytes():raise ValueError("wrong embedded BPF object")
meta["embedded_bpf_sha256"]=hashlib.sha256(obj.read_bytes()).hexdigest()
put(path/"agent.json",json.dumps(meta,sort_keys=True,indent=2).encode())
