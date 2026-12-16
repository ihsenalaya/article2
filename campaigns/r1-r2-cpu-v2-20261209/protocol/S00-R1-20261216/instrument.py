"""Generate two disposable build trees from immutable archives only."""
from pathlib import Path
import shutil,sys,subprocess
here=Path(__file__).resolve().parent
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError((a,s.count(a)))
    return s.replace(a,b)
def install(root):
    rev=root.name=='revision'
    ag=root/'ebpf-agent/cmd/agent'
    def tool(name,dest):
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(here/'tools'/(name+'.go.in'),dest)
    if rev:
        for name in ['guard','guard_test']:tool(name,ag/(name+'.go'))
        for name in ['hook','hook_test']:tool(name,ag.parent/'startup-hook'/(name+'.go'))
        tool('probe',ag.parent/'startup-probe/main.go')
    for src in [ag/'main.go',root/'operator/cmd/runtime-guard-launcher/main.go']:
        s=src.read_text()
        i=s.index('// monotonicRawNs reads')
        j=s.index('func monotonicRawNs()',i)
        s=s[:i]+'// S-only instrumentation uses the node clock shared with BPF.\n'+s[j:]
        s=s.replace('CLOCK_MONOTONIC_RAW','CLOCK_MONOTONIC').replace('monotonicRawNs','startupMonoNs')
        if src.parent==ag:
            s=replace(s,'cgroupIDs, err := tracker.resolver.Track(string(pod.UID))','''cgroupIDs, err := tracker.resolver.Track(string(pod.UID))
        if err==nil{logger.Info("startup resolved","uid",string(pod.UID),"leaves",cgroupIDs,"generation",p.Generation,"observed_ns",startupMonoNs())}''')
            s=replace(s,'bpfAgent.ReadEvents(acc.handle)','''bpfAgent.ReadEvents(func(e bpfobjs.AgentEvent){
                if e.Type==3 {logger.Info("startup connect","tid",e.Pid,"pid",e.Tgid,"leaf",e.CgroupId,"ns",e.TimestampNs,"port",e.DestPort,"decision",e.Decision,"mode",e.HookMode)}
                acc.handle(e)
            })''')
            if rev:
                s=replace(s,'type trackedPod struct {','type trackedPod struct {\n startupApplied int64')
                s=replace(s,'go pollLoop(ctx, logger,','''if os.Getenv("RG_S_GATE")=="required"{
                    if !trust.enabled||mode!=lsmdetect.ModeEnforce||*benchmarkModeEnabled {logger.Error("startup gate requires trusted enforcement");os.Exit(1)}
                    if err:=listenStartup(ctx,logger,k8sClient,bpfAgent,tracker,*cgroupRoot,*nodeName,trust);err!=nil{logger.Error("startup gate unavailable","error",err);os.Exit(1)}
                }
                go pollLoop(ctx, logger,''')
                s=replace(s,'err = bpfAgent.ApplyPlan(plan)','''before:=startupMonoNs()
                    err = bpfAgent.ApplyPlan(plan)
                    logger.Info("startup plan","uid",string(pod.UID),"leaf",id,"generation",p.Generation,"from_ns",before,"to_ns",startupMonoNs(),"ok",err==nil,"trusted",result.Trusted,"enforce",enforcementMode==1,"skipped",len(skipped))
                    if len(skipped)>0 && os.Getenv("RG_S_GATE")=="required"{err=fmt.Errorf("partial plan")}''')
                s=replace(s,'next.lastAuthSync = now','next.lastAuthSync = now\n next.startupApplied=startupMonoNs()')
            else:
                s=replace(s,'if err := bpfAgent.ApplyPlan(plan); err != nil {','''before:=startupMonoNs()
            planErr:=bpfAgent.ApplyPlan(plan)
            logger.Info("startup plan","uid",string(pod.UID),"leaf",cgroupID,"generation",p.Generation,"from_ns",before,"to_ns",startupMonoNs(),"ok",planErr==nil,"trusted",trust.enabled && effectiveP==p,"enforce",enforcementMode==1,"skipped",len(skipped))
            if err := planErr; err != nil {''')
        src.write_text(s)
    if rev:
        p=ag/'guard.go'
        p.write_text(p.read_text().replace('monotonicRawNs','startupMonoNs'))
    subprocess.run(['gofmt','-w',ag,root/'operator/cmd/runtime-guard-launcher']+([ag.parent/'startup-hook'] if rev else []),check=True)
if __name__=='__main__':
    base=Path(sys.argv[1]).resolve()
    assert base!=here and not (base/'.git').exists()
    for arm in ['baseline','revision']:install(base/arm)
