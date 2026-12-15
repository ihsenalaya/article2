"""One writer. Never repeat or overwrite a started slot."""
from orchestrate import *
from hygiene import boundary
import fcntl,datetime

def gate():
    assert not (private/'finished').exists()
    os.kill(int((private/'guard.pid').read_text()),0)
    assert time.time()-int((private/'epoch').read_text())<2400
    assert (private/'enrolled.json').exists()
    assert (here/'calibration/check-02/SHA256SUMS').exists()
    assert (here/'qualified.json').exists()
    assert sp.run(['python3','-B',frozen/'plan.py','--check'],stdout=sp.DEVNULL).returncode==0
    assert sp.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=frozen).returncode==0
    assert sp.run(["sha256sum","--quiet","-c","acquisition.sha256"],cwd=frozen).returncode==0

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
            assert (here/'between'/(slot+'-after.json')).exists()
            assert any(line['slot']==slot and line['event']=='sealed' for line in map(json.loads,(here/'ledger.jsonl').read_text().splitlines()))
            continue
        gate()
        if (here/'ledger.jsonl').exists():
            assert not any(json.loads(line)['slot']==slot for line in (here/'ledger.jsonl').read_text().splitlines())
        boundary(slot,'before')
        gate()
        log(slot=slot,case=row['case'],event='started')
        try:
            name=trial(row,path)
            records={x.name for x in path.iterdir()}
            for file in ('P-before.json','P-after.json','D-before.json','D-after.json','T-before.json',
                         'T-after.json','issuer.json','agent.log','pod-after.json','maps-after.json','verdicts.jsonl','receiver.jsonl'):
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
            assert json.loads((path/'issuer.json').read_bytes())['token_sha256']==json.loads((path/'D-before.json').read_bytes())['token_sha256']
            from verify_private import check
            from analyze import audit
            from crosscheck import hashes
            import tempfile
            check(path,private)
            hashes(path)
            with tempfile.TemporaryDirectory() as work:
                audit(path,TOOLS/"verify-evidence",Path(work))
            retire(name)
            boundary(slot,'after',name)
            parts=sorted((here/'between').glob(slot+'-*'))
            assert len(parts) in (3,4)
            log(slot=slot,event='sealed',sha256=hashlib.sha256(payload).hexdigest(),
                controls={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in parts})
        except Exception as exc:
            log(slot=slot,event='hold',reason=type(exc).__name__)
            raise

if __name__=='__main__':
    with (private/'runner.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows=list(csv.DictReader((frozen/'slots.csv').open()))
        assert len(rows)==40
        run(rows[:int(sys.argv[1])])
