"""Incremental offline candidate against the exact Q2 derivative."""
import sys,shutil
from pathlib import Path
src=Path(__file__).parent
base=Path(sys.argv[1]).resolve()
assert base.name=='baseline' and not (base/'.git').exists()
ag=base/'ebpf-agent/cmd/agent'
p=ag/'main.go'
s=p.read_text()
def once(a,b):
    global s
    if s.count(a)!=1:raise ValueError(a)
    s=s.replace(a,b)
once('type podTracker struct {','type podTracker struct {\n failed failedPlans')
once('for _, cgroupID := range cgroupIDs {\n\t\t\tplan, skipped','for i, cgroupID := range cgroupIDs {\n\t\t\tplan, skipped')
for message,end in [('build policy plan','i'),('apply policy plan','i+1')]:
    key='logger.Error("'+message+'",'
    once(key,'tracker.rememberFailed(&pod,cgroupIDs[:'+end+'])\n'+key)
key='logger.Error("mark policy enforcement ready",'
once(key,'tracker.rememberFailed(&pod,cgroupIDs)\n'+key)
key='next.cleanupOnly = cleanupHistory(prev, next)'
once(key,key+'\n tracker.mergeFailed(next)')
key='logger.Info("forgot revoked pod (target pod gone)", "policy", key)\n\t}\n\ttracker.mu.Unlock()'
once(key,key.replace('tracker.mu.Unlock()', 'tracker.retireFailed(ctx,c,logger,bpfAgent.RevokeCgroup)\n tracker.mu.Unlock()'))
for name in ['failed','failed_test']:shutil.copyfile(src/(name+'.go.in'),ag/(name+'.go'))
p.write_text(s)
