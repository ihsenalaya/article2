"""Download only the tagged E1/E4 and B1 reference objects in a shallow reviewer clone."""
from pathlib import Path
import csv, subprocess
import profile_check as pc
import history

def git(*args,body=None):
    return subprocess.run(['git',*args],input=body,capture_output=True,check=True).stdout

def populate():
    if git('remote','get-url','origin').decode().strip()!='https://github.com/ihsenalaya/article2.git':
        raise ValueError('expected official HTTPS origin')
    git('fetch','-q','--no-tags','--depth=1','--filter=blob:none','origin',pc.REVISION,
        history.TAG+':'+history.TAG)
    if git('rev-parse','v1.0.0^{commit}').decode().strip()!=history.COMMIT:
        raise ValueError('unexpected submission')
    dirs=[f"calibration/BP-{i:02}" for i in range(1,6)]
    dirs+=[f"records/B1-{i:03}" for i in range(1,46)]+["records/B1-029-r2"]
    files=["reservation.json","restored.json","enrolled.json","restore-check.json"]
    files+=[f"{d}/{n}" for d in dirs for n in ("config.json","pod-before.json","pod-after.json","SHA256SUMS")]
    refs=[pc.REVISION+':'+pc.B1+'/'+p for p in files]
    names=['e1-steady-state.jsonl','e4-event-integrity.jsonl']
    with history.TABLE.open(encoding='utf-8') as f:
        for row in csv.DictReader(f):
            run=row['run_id']
            names.append(run+'.json')
            if run.startswith('e4-'):names.append(run+'.evidence.json')
    refs.extend(history.RAW+'/'+p for p in names)
    import tempfile,os
    base=git('rev-parse','--absolute-git-dir').decode().strip()
    with tempfile.TemporaryDirectory() as work:
        ids=[]
        for i in range(0,len(refs),50):
            ids.extend(git('rev-parse',*refs[i:i+50]).decode().splitlines())
        if len(ids)!=len(refs) or not all(len(oid)==40 for oid in ids):
            raise ValueError('incomplete object list')
        # An unattached tree allows a single batch download. The temporary
        # index and its empty checkout live outside the reviewer clone.
        tree=git('mktree','--missing',body=''.join('100644 blob '+oid+'\t'+oid+'\n' for oid in sorted(set(ids))).encode()).strip().decode()
        env=dict(os.environ,GIT_DIR=base,GIT_WORK_TREE=work,GIT_INDEX_FILE=str(Path(work)/'index'))
        cmd=['git','-c','core.sparseCheckout=false','-c','core.longpaths=true']
        subprocess.run(cmd+['read-tree','-mu',tree],cwd=work,env=env,check=True)
        if not all((Path(work)/name).is_file() for name in ids):raise ValueError('incomplete history')
    print(len(refs),'reference paths fetched')
if __name__=='__main__':populate()
