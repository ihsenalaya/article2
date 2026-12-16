"""One persistent driver. A held or partially sealed slot is never reissued."""
from run import drive,record,here,private,frozen,sp,time,sys,os,json,hashlib
from protect import filter_trace
from verify import verify,read,rows,table
from plan import roster
import fcntl
def seal(d):
    filter_trace(d)
    sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=d,check=True)
def stage(names):
    sp.run(['python3','-B',private/'stagepub.py',*names],cwd=here,check=True)
def push(message):
    sp.run(['bash',private/'publish.sh',message],cwd=here,check=True)
def drive_all():
    sp.run(['sha256sum','--quiet','-c','freeze.sha256'],cwd=here,check=True)
    assert read(here,'qualified')['formal_eligible'] is True
    assert (private/'epoch').read_text().strip()=='1797403151'
    ledger=here/'ledger.jsonl'
    summary=[]
    pending=[]
    for r in roster():
        slot=r['slot'];d=here/'records'/slot
        events=[e for e in rows(here,'ledger') if e['slot']==slot]
        if events:
            assert [e['event'] for e in events if e['event']!='hold']==['reserved','sealed','verified'],slot
            seal(d)
            summary.append(read(here/'analysis'/slot,'summary'))
            continue
        if time.time()>=1797412751-90:break
        assert not d.exists()
        try:
            drive(slot,r['version'],r['condition'],False)
            seal(d)
            info=verify(d,here/'analysis'/slot)
            assert not info['before'] and not info['after']
            record(ledger,event='verified',slot=slot,summary=digest(here/'analysis'/slot/'summary.json'))
        except BaseException:
            if d.exists() and (d/'trace-end.json').exists():filter_trace(d)
            record(ledger,event='hold',slot=slot)
            raise
        summary.append(info)
        pending.extend(['records/'+slot,'analysis/'+slot])
        table(here/'analysis/formal.csv',summary)
        if len(summary)%8==0 or time.time()-int((private/'latest').read_text())>2100:
            stage(pending+['ledger.jsonl','analysis/formal.csv','socket-maintenance.jsonl'])
            push('S: preserve independently verified formal starts through '+slot)
            pending=[]
    if pending:
        stage(pending+['ledger.jsonl','analysis/formal.csv','socket-maintenance.jsonl'])
        push('S: publish final complete block and partial-block observations')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
if __name__=='__main__':
    with (private.parent/'s-prep-20261216/driver.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        drive_all()
