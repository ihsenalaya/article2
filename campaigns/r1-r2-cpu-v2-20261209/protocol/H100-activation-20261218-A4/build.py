"""Build the target-specific agent in a fresh directory, without changing CPU sources."""
import hashlib, json, os, shutil, subprocess, sys
from pathlib import Path
here=Path(__file__).resolve().parent
protocol=here.parent
sys.path.insert(0,str(protocol/"H100-R7-20261217/environment"))
from package_h0 import image, REPO, SRC

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def once(s,old,new):
    if s.count(old)!=1:
        raise ValueError("base source drift")
    return s.replace(old,new)

def generate(dest,obj):
    expected=json.loads((protocol.parent/"experiments/HCPU/H100-install-20261218-A3/corrected-build.json").read_bytes())
    if sha(obj)!=expected["embedded_bpf_sha256"]:
        raise ValueError("unexpected kernel profile")
    dest.mkdir(mode=0o700,parents=True,exist_ok=False)
    for n in ("ebpf-agent","operator"):
        shutil.copytree(REPO/n,dest/n,ignore=shutil.ignore_patterns("vendor","*.exe",".git","__pycache__"))
    module=dest/"ebpf-agent"
    for extra in ("report_linux.go","report_linux_test.go"):
        shutil.copyfile(here/"cmd/agent"/(extra+".txt"),module/"cmd/agent"/extra)
    shutil.copyfile(obj,module/"internal/bpfobjs/agent_x86_bpfel.o")
    for package in ("internal/loader","cmd/agent"):
        for suffix in ("","_test"):
            f="retire_gpu"+suffix+".go"
            shutil.copyfile(here/package/(f+".txt"),module/package/f)
    main=module/"cmd/agent/main.go"
    src=main.read_text()
    if sha(main)!=BASE_MAIN:raise ValueError("agent source drift")
    src=once(src,'type podTracker struct {','type podTracker struct {\n\tgpuPending map[uint64]gpuCandidate')
    src=once(src,'prev, hadPrevious := tracker.tracked[key]',
        'if trust.gpu != nil && pod.Spec.RuntimeClassName != nil && *pod.Spec.RuntimeClassName == "nvidia" {\n'
        '\t\t\ttracker.rememberGPU(&pod, cgroupIDs)\n\t\t}\n\t\tprev, hadPrevious := tracker.tracked[key]')
    src=once(src,'logger.Info("forgot revoked pod (target pod gone)", "policy", key)\n\t}\n\ttracker.mu.Unlock()',
        'logger.Info("forgot revoked pod (target pod gone)", "policy", key)\n\t}\n'
        '\tif trust.gpu != nil {\n\t\tif writer, ok := bpfAgent.(denyRetirer); ok {\n'
        '\t\t\ttracker.sweepGPU(ctx, logger, c, writer, func()(map[uint64]bool,error){return hostInventory(trust.gpu.root)})\n'
        '\t\t}\n\t}\n\ttracker.mu.Unlock()')
    src=once(src,'if err := c.Status().Update(ctx, obj); err != nil {\n\t\tlogger.Error("update RuntimePlacementEvidence status"',
        'publish := func()error{return c.Status().Update(ctx, obj)}\n'
        '\tvar publicationError error\n'
        '\tif _, bound := signingKey.(evidence.BoundSigner); bound {\n'
        '\t\tpublicationError=storeReport(reportRoot, obj, publish)\n'
        '\t} else { publicationError=publish() }\n'
        '\tif err:=publicationError; err!=nil {\n\t\tlogger.Error("update RuntimePlacementEvidence status"')
    hook="func (a *accumulator) handle(e bpfobjs.AgentEvent) {"
    src=once(src,hook,hook+LOGGING)
    main.write_text(src)
    return module

def build(dest,obj):
    if sys.platform!="linux":raise ValueError("use Linux amd64")
    module=generate(dest,obj)
    env=dict(os.environ,GOOS="linux",GOARCH="amd64",CGO_ENABLED="0",GOWORK="off",GOTOOLCHAIN="local",GOPROXY="off")
    def run(*cmd):
        subprocess.run(cmd,cwd=module,check=True,env=env)
    run("gofmt","-w","cmd/agent/main.go",*[str(f.relative_to(module)) for f in list(module.rglob("retire_gpu*.go"))+list(module.rglob("report_linux*.go"))])
    run("go","test","-count=1","-mod=readonly","-p=2","./cmd/agent","./internal/loader","./internal/gpugate","./internal/policy","./pkg/tpmtrust")
    binary="agent-retire4"
    exe=dest/"images"/binary
    exe.parent.mkdir()
    run("go","build","-p=2","-mod=readonly","-trimpath","-buildvcs=false","-ldflags=-s -w -buildid=","-o",str(exe),"./cmd/agent")
    if obj.read_bytes() not in exe.read_bytes():raise ValueError("missing embedded object")
    meta=image(dest,binary,"0:0")
    meta.update(embedded_bpf_sha256=sha(obj),generated_main_sha256=sha(module/"cmd/agent/main.go"),
        builder_sha256=sha(here/"build.py"),go=subprocess.check_output(["go","version"],env=env,text=True).strip(),
        overlay={f.relative_to(here).as_posix():sha(f) for f in sorted(here.rglob("*.go.txt"))})
    (dest/"build.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")

BASE_MAIN="39d602cc47053c0a8049bd7b2cafb8a6f757de082d3bbb0a5f571e1889960c32"
LOGGING=r"""
    if e.Type==4 {
        path := make([]byte,0,len(e.Path))
        for _,c := range e.Path { if c==0 {break}; path=append(path,byte(c)) }
        if string(path)=="/dev/nvidia0" {
            fmt.Printf("H0_DEVICE %d %d %d %d %d %d /dev/nvidia0\n",e.TimestampNs,e.CgroupId,e.Tgid,e.Pid,e.HookMode,e.Decision)
        }
    }
"""
if __name__=="__main__":
    build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
