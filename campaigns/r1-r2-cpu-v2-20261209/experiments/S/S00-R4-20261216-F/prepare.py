"""Generate a fresh S-R4 collector from the verified R2 archive and guarded edits."""
from pathlib import Path
import hashlib,json,sys
HERE=Path(__file__).resolve().parents[3]/'protocol'/'S00-R4-20261216-F'
R=HERE.parents[1]/'experiments/S/S00-R2-20261216'
def once(s,old,new):
    if s.count(old)!=1:raise ValueError('input drift: '+old[:60])
    return s.replace(old,new)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def kernel(s):
    i=s.index('    # Some Go threads')
    j=s.index('    output=[]',i)
    s=s[:i]+"""    from linkage import pair
    observed=set(tids)
    chosen=pair(rows,entries,tids)
    need(len(rx)==sum(r['connect_errno']==0 for r in rows),'missing witness')
"""+s[j:]
    s=once(s,"k=entries[pairs[a['id']]]","k=chosen[a['id']]")
    s=once(s,"'unique_lsm'","'unique_syscall_intersection'")
    return once(s,"need(h['mode']==1 and key not in hooks","need(h['decision'] in (0,1) and h['mode']==1 and key not in hooks")
def verifier(s):
    s=once(s,'def verify(d,output):',"""def verify(d,output):
    from facts import preserve
    facts,joined,errors=preserve(d,output)
    assert facts['markers'] is not None and not errors and len(joined)==1000,'incomplete raw linkage'""")
    s=once(s,"    if slot['version']=='revision':\n        stages['provisional']", """    revision_order=None
    if slot['version']=='revision':
        stages['provisional']""")
    s=once(s,"        assert stages['created']<=stages['provisional']","        revision_order=stages['created']<=stages['provisional']")
    s=once(s,'    return summary',"""    from facts import durable
    durable(output/'ordering.json',dict(revision_order=revision_order,observed_effects=summary['pre_receipts']+summary['post_receipts']))
    assert revision_order is not False,'early revision execution or invalid stage order'
    return summary""")
    return s
def generate(out):
    if out.name!=HERE.name or out.exists():raise ValueError('new isolated directory required')
    hashes=json.loads((HERE.parent/R.name/'checks/generated.json').read_text())
    out.mkdir(parents=True)
    for k,h in hashes.items():
        f=R/k
        if sha(f)!=h:raise ValueError(k)
        s=f.read_text()
        if k=='kernel.py':s=kernel(s)
        if k=='verify.py':s=verifier(s)
        if k=='setup.py':
            s=once(s,"(here/'pilot.py','pilot.py')","(here/'namespace_ready.py','namespace_ready.py'),(here/'pilot.py','pilot.py')")
        if k=='pilot.py':
            s=once(s,"    put('fixture.json',fixture)","""    from namespace_ready import ready as namespace_ready
    put('namespace-ready.json',namespace_ready(kub,ns,case=='S2'))
    put('fixture.json',fixture)""")
        if k=='orchestrate.py':
            s=once(s,"allowed={'setup.json',","allowed={'namespace-ready.json','setup.json',")
        if k=='controls.py':
            s=once(s,"    kub('create namespace '+ns)","""    kub('create namespace '+ns)
    from namespace_ready import ready as namespace_ready
    write(d/'namespace-ready.json',namespace_ready(lambda *a:kub(' '.join(a)),ns,False))""")
        if k=='run.py':
            s=once(s,"    record(ledger,event='reserved',**row)","""    if ledger.exists():
        assert not any(json.loads(line)['slot']==slot for line in ledger.read_text().splitlines()),'reserved slot'
    record(ledger,event='reserved',**row)""")
        (out/k).write_text(s)
    for name in ('nonevaluable.py','namespace_ready.py','linkage.py','facts.py','policy_s.py','controller.py','reservation.py','clock_source.py','host_clock.ps1','segment.py','segment.json','roster.py','estimate.py',
                 'gates.py','qualification.py','supervisor.py','lifecycle.py','publication.py','stimulus.py','fixture.py','prepare.py'):
        (out/name).write_bytes((HERE/name).read_bytes())
    # The canonical policy and roster must resolve to the protocol tree, never the data directory.
    for name in ('roster','prepare'):
        p=out/(name+'.py')
        p.write_text(once(p.read_text(),'\nHERE=Path(__file__).resolve().parent\n',
            "\nHERE=Path(__file__).resolve().parents[3]/'protocol'/'"+HERE.name+"'\n"))
    for f in out.glob('*.py'):compile(f.read_text(),f.name,'exec')
    return {f.name:sha(f) for f in sorted(out.iterdir())}
if __name__=='__main__':print(json.dumps(generate(Path(sys.argv[1])),indent=2,sort_keys=True))
