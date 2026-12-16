"""Ephemeral orchestration fixtures and a local-only Git mirror. No empirical output."""
import tempfile,types,sys,os,json,subprocess as sp,time
from pathlib import Path
from unittest.mock import patch
import controller as c
def simulate(tmp):
    repo=tmp/'ephemeral'
    root=repo/'S'/c.ID
    vault=tmp/'private'/c.ID
    for d in (root,vault):d.mkdir(parents=True)
    env=dict(os.environ,GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM='1',GIT_ALLOW_PROTOCOL='file')
    def git(*args):
        return sp.check_output(['git',*args],cwd=repo,env=env,stderr=sp.PIPE,text=True).strip()
    git('init','-q','-b','fixtures')
    git('init','--bare','-q',str(tmp/'mirror'))
    from reservation import ticket
    t=ticket(c.get(c.Q2/'prices.json'))
    now=t['epoch']
    c.write_new(vault/'reservation.json',t)
    for k in ('epoch','latest'):(vault/k).write_text(str(now))
    def record(p,**fields):
        with p.open('a') as f:f.write(json.dumps(fields)+'\n')
    seen=set();pushed=[]
    plan={r['slot']:r for r in c.roster()}
    def drive(name,v,case,pilot):
        assert not pilot and name not in seen;seen.add(name)
        d=root/'records'/name;d.mkdir(parents=True)
        for event in ('reserved','sealed'):
            record(root/'ledger.jsonl',event=event,series=c.ID,trial='fixture-'+name,slot=name,name=name,version=v,condition=case,reference=c.REFERENCES[v])
    def audit(d,out,verify,r,private):
        out.mkdir(parents=True)
        name=d.name
        row=dict(slot=name,condition=r['condition'],version=c.REFERENCES[r['version']],classification='effect',before=0,after=0,
                 calls=1000,verified_cleanup=True,valid=True,trial='fixture-'+name,report=name,uid=name,container=name,
                 decision=name,policy=name,boot='fixture',raw_digest=c.digest_tree(d))
        c.write_new(out/'result.json',row)
        return row
    def publish(path,last):
        git('add','--','S')
        git('-c','user.name=LocalTest','-c','user.email=test@example.invalid','commit','-qm',last)
        git('push','-q',str(tmp/'mirror'),'HEAD:refs/heads/fixtures')
        sha=git('rev-parse','HEAD')
        assert git('ls-remote',str(tmp/'mirror'),'refs/heads/fixtures').split()[0]==sha
        pushed.append(last)
        if len(pushed)==8:raise InterruptedError('simulated outage after durable checkpoint')
    mocked={'run':types.SimpleNamespace(here=root,record=record,drive=drive),'verify':types.SimpleNamespace(verify=None),'protect':types.SimpleNamespace(filter_trace=lambda d:None)}
    old=sys.path[:]
    try:
        with patch.dict(sys.modules,mocked),patch.object(c,'audit',audit),patch.object(c,'preflight',lambda r,p:c.check_clock(p)):
            try:c.execute(root,vault,publish)
            except InterruptedError:assert len(seen)==32
            else:raise AssertionError('missing interruption')
            assert c.execute(root,vault,publish)==120000
            assert len(seen)==120 and len(pushed)==30 and c.ledger_state(c.rows(root/'ledger.jsonl'),list(plan.values()))==120
            assert int(git('--git-dir='+str(tmp/'mirror'),'rev-list','--count','refs/heads/fixtures'))==30
            first=root/'analysis/SR2-001/result.json'
            first.write_text('{}')
            try:c.execute(root,vault,publish)
            except ValueError as exc:assert 'result changed' in str(exc)
            else:raise AssertionError('tamper undetected')
    finally:sys.path[:]=old
    print('SIMULATION ONLY. 120 unique slots, 30 verified local Git checkpoints. Resume after 32. Tampering detected.')
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:simulate(Path(tmp))
