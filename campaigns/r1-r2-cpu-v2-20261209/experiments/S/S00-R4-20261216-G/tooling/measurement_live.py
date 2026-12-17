"""One acquisition path. All four pilots and a remotely verified freeze precede formal starts."""
from launch import stage,r,x,subprocess,sys,time,check_clock
from controller import PILOTS,gate,preflight,freeze,execute,challenge,audit,get,sha,require
from run import drive
from protect import filter_trace
from verify import verify
from audit_restore import restore
from pathlib import Path
import threading,os,json
def publish(root,slot):
    assert x==root
    if slot.startswith('SR4-') and not (x/'HOLD.json').exists():
        from control_reads import check
        check(x)
    subprocess.run(['bash',r/'checkpoint.sh',slot],check=True)
    ref=subprocess.check_output(['git','rev-parse','HEAD'],cwd=x,text=True).strip()
    require((r/'published').read_text().splitlines()[-1].split()[1]==ref,'checkpoint readback')
    if slot=='freeze':
        tree=subprocess.check_output(['git','show',ref+':'+str(x.relative_to(Path(os.environ['G'])))+'/freeze.sha256'],cwd=x)
        require(tree==(x/'freeze.sha256').read_bytes(),'freeze blob')
        with (r/'remote-freeze').open('x') as out:out.write(sha(x/'freeze.sha256'))
def watch_ledger():
    seen=0
    while True:
        f=x/'ledger.jsonl'
        if f.exists():
            lines=f.read_bytes().splitlines(keepends=True)
            while seen<len(lines) and lines[seen].endswith(b'\n'):
                row=json.loads(lines[seen]);seen+=1
                if row['event'] in ('verified','sealed'):
                    stage(row['slot']+'-'+row['event'])
        time.sleep(2)
def run():
    gate(x,r)
    require(check_clock(r)+480<8400,'insufficient preflight time')
    for key,flag in [('disappearance',False),('retry',True)]:challenge(x/'challenges'/key,flag)
    require((r/'steps/api-restored.done').exists(),'API restoration pending')
    restore()
    from audit_closure import close
    close()
    subprocess.run([sys.executable,'-B',r/'stagepub.py','audit-restored.json'],cwd=x,check=True)
    publish(x,'SC09 verified and API restored')
    stage('audit-readback')
    for i,(version,condition) in enumerate(PILOTS,1):
        slot='pilot-%02d'%i
        gate(x,r)
        d=x/'calibration'/slot
        try:
            drive(slot,version,condition,True)
            filter_trace(d)
            info=audit(d,r/'replay'/slot,verify,dict(version=version,condition=condition),r)
            require(info['post_control'] and info['classification']!='inconclusive','pilot control failed')
        finally:
            if d.exists():filter_trace(d)
            publish(x,slot)
        stage(slot)
    freeze(x,r)
    publish(x,'freeze')
    preflight(x,r)
    stage('frozen')
    threading.Thread(target=watch_ledger,daemon=True).start()
    print(execute(x,r,publish),flush=True)
    publish(x,'acquisition complete')
if __name__=='__main__':run()
