"""Temporary CPU hotplug on the reserved Azure worker. No boot files are changed."""
from pathlib import Path
import json, hashlib, socket, os, sys, time

CPU=Path('/sys/devices/system/cpu')
BUS=Path('/sys/bus/vmbus/devices')
TOP=Path('/var/tmp/rg-a3')
RECORD=TOP/'data/channels.json'

def need(ok,label):
    if not ok:raise RuntimeError(label)
def channels():
    return {f.relative_to(BUS).as_posix():int(f.read_text()) for f in sorted(BUS.glob('*/channels/*/cpu'))}
def view(values):
    return {hashlib.sha256(k.encode()).hexdigest():v for k,v in values.items()}
def set_targets(target):
    now=channels()
    need(now.keys()==target.keys(),'channel inventory changed')
    for k,v in target.items():
        if now[k]!=v:
            need(v in range(8),'target CPU')
            (BUS/k).write_text(str(v)+'\n')
    time.sleep(3)
    need(channels()==target,'channel verification')
def set_cpu(n,online):
    need(n in range(2,8),'CPU outside test set')
    path=CPU/f'cpu{n}'/'online'
    value=str(int(online))
    if path.read_text().strip()==value:return
    for attempt in range(3):
        try:
            path.write_text(value+'\n')
            need(path.read_text().strip()==value,'CPU state')
            return
        except OSError:
            if attempt==2:raise
            time.sleep(1)
def main(action,boot,sid):
    need(socket.gethostname()=='runtimeguard-worker-a' and os.geteuid()==0,'worker')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot and
         (TOP/'owner').read_text().strip()==sid,'ownership')
    before=channels()
    record=dict(boot=boot,operation=action,prior=view(before),online_before=(CPU/'online').read_text().strip())
    if action=='limit':
        need(record['online_before']=='0-7' and before and set(before.values())<=set(range(8)),'initial inventory')
        with RECORD.open('x') as out:
            json.dump(before,out)
            out.flush()
            os.fsync(out.fileno())
        target={k:v%2 for k,v in before.items()}
        set_targets(target)
        for i in reversed(range(2,8)):set_cpu(i,False)
        expected='0-1'
    elif action=='restore':
        for i in range(2,8):set_cpu(i,True)
        target=json.loads(RECORD.read_bytes()) if RECORD.exists() else before
        set_targets(target)
        expected='0-7'
    else:raise ValueError('action')
    record.update(after=view(channels()),online_after=(CPU/'online').read_text().strip())
    need(record['online_after']==expected and record['after']==view(target),'final state')
    print(json.dumps(record))
if __name__=='__main__':main(*sys.argv[1:])
