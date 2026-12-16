"""Generate the cleanup-only derivative in a private build tree, after common instrumentation."""
from pathlib import Path
import sys,shutil
base=Path(sys.argv[1]).resolve()
assert base.name=='baseline' and not (base/'.git').exists()
ag=base/'ebpf-agent/cmd/agent'
for name in ['cleanup','cleanup_test']:shutil.copyfile(Path(__file__).parent/(name+'.go.in'),ag/(name+'.go'))
p=ag/'main.go'
s=p.read_text()
def once(a,b):
    global s
    if s.count(a)!=1:raise ValueError(a)
    s=s.replace(a,b)
once('"k8s.io/apimachinery/pkg/api/meta"','apierrors "k8s.io/apimachinery/pkg/api/errors"\n "k8s.io/apimachinery/pkg/api/meta"')
once('type trackedPod struct {','type trackedPod struct {\n cleanupOnly map[uint64]bool')
once('type podTracker struct {','type podTracker struct {\n cleanupRoot string')
once('return &podTracker{resolver:', 'return &podTracker{cleanupRoot:cgroupRoot,resolver:')
once('tracker.tracked[key] = next','next.cleanupOnly=cleanupHistory(prev,next)\n tracker.tracked[key] = next')
once('if err := c.Get(ctx, info.targetRef, &pod); err == nil && string(pod.UID) == info.podUID {','''lookup:=c.Get(ctx,info.targetRef,&pod)
        if lookup!=nil && !apierrors.IsNotFound(lookup){continue}
        if lookup == nil && string(pod.UID)==info.podUID {''')
once('tracker.resolver.Untrack(info.podUID)','''if err:=cleanupGone(tracker.cleanupRoot,info,bpfAgent.RevokeCgroup);err!=nil{
            logger.Warn("deferred retired leaf cleanup","podUID",info.podUID,"error",err)
            continue
        }
        logger.Info("retired leaf cleanup complete","podUID",info.podUID)
        tracker.resolver.Untrack(info.podUID)''')
p.write_text(s)
