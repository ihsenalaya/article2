"""One writer. Resume sealed trials only. Never replace an adverse observation."""
from orchestrate import *
from hygiene import boundary
from analyze import audit
from verify_private import check
import fcntl,datetime

def gate():
    assert __debug__ and not (private/'finished').exists()
    os.kill(int((private/'guard.pid').read_text()),0)
    assert time.time()-int((private/'epoch').read_text())<2400
    assert time.time()-int((private/'latest').read_text())<2400
    for target in ['SHA256SUMS','acquisition.sha256']:
        sp.run(['sha256sum','--quiet','-c',target],cwd=frozen,check=True)
    sp.run(['sha256sum','--quiet','-c',frozen/'checks/tools.sha256'],cwd=private,check=True)
    sp.run(['python3','-B',frozen/'plan.py','--check'],check=True)

def log(path,**fields):
    with path.open('a') as f:
        line=json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),**fields))
        f.write(line+'\n')
        f.flush()
        os.fsync(f.fileno())
        print(line,flush=True)

def drive(row,pilot):
    slot=row['slot']
    group='calibration' if pilot else 'records'
    path=here/group/slot
    journal=here/('pilots.jsonl' if pilot else 'ledger.jsonl')
    history=[json.loads(line) for line in journal.read_text().splitlines() if json.loads(line)['slot']==slot] if journal.exists() else []
    if path.exists() or history:
        assert [x['event'] for x in history]==['started','sealed'],slot
        sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=path,check=True)
        assert history[1]['controls']=={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (here/'between').glob(slot+'-*')}
        return
    gate()
    boundary(slot,'before')
    gate()
    log(journal,slot=slot,case=row['case'],event='started')
    try:
        name=trial(dict(row,slot='pilot') if pilot else row,path)
        check(path,private)
        outcome,bounds=audit(path,TOOLS/'verify-evidence')
        payload=sp.check_output(['sha256sum',*sorted(f.name for f in path.iterdir())],cwd=path)
        write(path/'SHA256SUMS',payload)
        sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=path,check=True)
        retire(name)
        boundary(slot,'after',name)
        controls={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (here/'between').glob(slot+'-*')}
        log(journal,slot=slot,event='sealed',outcome=outcome['outcome'],sha256=hashlib.sha256(payload).hexdigest(),controls=controls)
    except Exception as exc:
        log(journal,slot=slot,event='hold',reason=type(exc).__name__)
        raise

if __name__=='__main__':
    with (private/'runner.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows=list(csv.DictReader((frozen/'slots.csv').open()))
        assert len(rows)==30
        if sys.argv[1]=='pilot':
            for i,case in enumerate(['other','retired','counter'],1):
                row=next(x for x in rows if x['case']==case)
                drive(dict(row,slot=f'check-{i:02d}',block='0'),True)
            sp.run(['python3','-B',here/'qualify_pilots.py',TOOLS/'verify-evidence'],check=True)
        else:
            assert (here/'qualified.json').exists()
            sp.run(['sha256sum','--quiet','-c','qualification.sha256'],cwd=here,check=True)
            for row in rows[:int(sys.argv[1])]:drive(row,False)
