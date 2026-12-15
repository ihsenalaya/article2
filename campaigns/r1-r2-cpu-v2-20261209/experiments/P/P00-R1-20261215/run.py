"""One writer. Never repeat or overwrite a started slot."""
from orchestrate import *
from hygiene import clean
import fcntl,datetime

def gate():
    assert not (private/'finished').exists()
    os.kill(int((private/'guard.pid').read_text()),0)
    assert time.time()-int((private/'epoch').read_text())<2400
    assert (private/'enrolled.json').exists()
    assert sp.run(['python3','-B',frozen/'plan.py','--check'],stdout=sp.DEVNULL).returncode==0
    assert sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=frozen).returncode==0

def log(**fields):
    now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with (here/'ledger.jsonl').open('a') as f:
        line=json.dumps(dict(utc=now,**fields))
        print(line,flush=True)
        f.write(line+'\n')
        f.flush();os.fsync(f.fileno())

def run(rows):
    for row in rows:
        slot=row['slot']
        path=here/'records'/slot
        if path.exists():
            if not (path/'SHA256SUMS').exists():raise RuntimeError('unsealed slot '+slot)
            sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=path,check=True)
            continue
        gate()
        clean(slot)
        gate()
        log(slot=slot,case=row['case'],event='started')
        try:
            name=trial(row,path)
            records={x.name for x in path.iterdir()}
            for file in ('P-before.json','P-after.json','D-before.json','D-after.json','T-before.json',
                         'agent.log','pod-after.json','maps-after.json','verdicts.jsonl','receiver.jsonl'):
                assert file in records,file
            assert json.loads((path/'end.json').read_text())['alive']
            assert (path/'pod-before.json').read_bytes()==(path/'pod-after.json').read_bytes()
            markers={r['marker'] for r in map(json.loads,(path/'receiver.jsonl').read_text().splitlines())}
            assert all(name+'-'+k in markers for k in ('control-before','before','control-after','control-flush'))
            for stream in ('evidence','policy'):
                journal=[json.loads(line)['type'] for line in (path/(stream+'.jsonl')).read_text().splitlines()]
                assert journal[-1]=='COLLECTION_STOPPED' and 'WATCH_OPEN' in journal
                assert not set(journal).intersection({'WATCH_ERROR','WATCH_GAP'})
            payload=sp.check_output(['sha256sum',*sorted(records)],cwd=path)
            write(path/'SHA256SUMS',payload)
            sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=path,check=True)
            log(slot=slot,event='sealed',sha256=hashlib.sha256(payload).hexdigest())
            retire(name)
        except Exception as exc:
            log(slot=slot,event='hold',reason=type(exc).__name__)
            raise

if __name__=='__main__':
    with (private/'runner.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows=list(csv.DictReader((frozen/'slots.csv').open()))
        assert len(rows)==40
        run(rows[:int(sys.argv[1])])
